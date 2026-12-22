#!/bin/bash
# Тихий запуск неинтерактивной операции. INSTALL_VERBOSE=1 — полный вывод.
# Рабочая команда остаётся на переднем плане; отдельный процесс только рисует спиннер.
run_with_progress() (
    trap - EXIT ERR
    progress_label=$1; shift
    progress_start=$SECONDS
    progress_log=''
    progress_pid=''
    progress_finish() {
        progress_rc=$?
        trap - EXIT INT TERM HUP
        if [[ -n $progress_pid ]]; then
            kill "$progress_pid" 2>/dev/null || :
            wait "$progress_pid" 2>/dev/null || :
            printf '\r\033[K'
        fi
        if ((progress_rc == 0)); then
            printf '[OK] %s (%s с)\n' "$progress_label" "$((SECONDS-progress_start))"
        else
            printf '[ERROR] %s (код %s)\n' "$progress_label" "$progress_rc" >&2
            [[ -z $progress_log ]] || cat -- "$progress_log" >&2 || :
        fi
        [[ -z $progress_log ]] || rm -f -- "$progress_log" || :
        exit "$progress_rc"
    }
    trap progress_finish EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    if [[ ${INSTALL_VERBOSE:-0} == 1 || ${SNOWY_INSTALL_VERBOSE:-0} == 1 ]] || ! progress_log=$(mktemp "${TMPDIR:-/tmp}/installer-progress.XXXXXXXX"); then
        printf '[INFO] %s...\n' "$progress_label"
        "$@" || exit "$?"
        exit 0
    fi
    if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
        progress_parent=$BASHPID
        (
            trap - EXIT ERR
            trap 'exit 0' INT TERM HUP
            frames=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
            i=0
            while kill -0 "$progress_parent" 2>/dev/null; do
                elapsed=$((SECONDS-progress_start))
                printf '\r\033[K\033[0;36m%s\033[0m %s [%02d:%02d]' "${frames[i]}" "$progress_label" "$((elapsed/60))" "$((elapsed%60))"
                i=$(((i+1)%${#frames[@]}))
                sleep 0.12
            done
        ) &
        progress_pid=$!
    else
        printf '[INFO] %s...\n' "$progress_label"
    fi
    "$@" > "$progress_log" 2>&1 || exit "$?"
    exit 0
)

# Главное меню: только при интерактивном запуске без аргументов.
if [[ $# == 0 && -t 0 ]]; then
    if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
        printf '\033[1;36m%s\n%s\033[0m\n%s\n\033[1;36m%s\033[0m\n\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'AntiScanner' 'Защита входящего трафика IPv4/IPv6' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
    else
        printf '%s\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'AntiScanner' 'Защита входящего трафика IPv4/IPv6' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' ''
    fi
    printf '%s\n' '  1. Установить / обновить' '  2. Удалить' '  0. Выход'
    read -r -p 'Выберите действие [0–2]: ' _ui_action || exit 1
    case "$_ui_action" in 1) ;; 2) set -- --uninstall ;; 0) exit 0 ;; *) printf '[ERROR] Неверный выбор.\n' >&2; exit 2 ;; esac
    unset _ui_action
fi
# AntiScanner: фильтрация входящих IPv4/IPv6 через ipset и защита от аномальных TCP-флагов.
# Самодостаточный установщик на Bash, стандартная библиотека Python 3 для разбора и транзакций.
set -euo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if [[ $# != 0 && ( $# != 1 || $1 != --uninstall ) ]]; then echo 'Использование: AntiScanner.sh [--uninstall]' >&2; exit 2; fi
if [[ $EUID -ne 0 ]]; then echo 'Запустите от имени root.' >&2; exit 1; fi
if [[ ! -x /usr/bin/python3 && ${1:-} != --uninstall ]]; then
    DEBIAN_FRONTEND=noninteractive run_with_progress 'Обновление индексов APT' apt-get update -qq && DEBIAN_FRONTEND=noninteractive run_with_progress 'Установка Python 3' apt-get install -y --no-install-recommends python3 || exit 1
fi
[[ -x /usr/bin/python3 ]] || { echo 'Требуется системный python3 (Ubuntu/Debian).' >&2; exit 1; }
umask 077
work=$(mktemp -d) || exit 1
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$work/core.py" <<'ANTISCANNER_INSTALL_PY'
import contextlib
import datetime
import fcntl
import hashlib
import grp
import ipaddress
import json
import os
import re
import shlex
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

os.environ['PATH']='/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
CONF_DIR=Path('/etc/antiscanner')
STATE=Path('/etc/antiscanner')
UPDATER=Path('/usr/local/bin/update-antiscanner.sh')
UNIT=Path('/etc/systemd/system')
CONF=CONF_DIR/'antiscanner.conf'
CURRENT=STATE/'current.json'
LEGACY=STATE/'ipsets.save'
LOCK=Path('/run/antiscanner.lock')
LOG=Path('/var/log/antiscanner_update.log')
ROTATE=Path('/etc/logrotate.d/antiscanner')
SETS={4:'antiscanner_v4',6:'antiscanner_v6'}
TCP_CHAIN='TCP-FLAGS-PROTECT'
CHAIN='SCANNERS-BLOCK'
MARK_BEGIN='# --- AntiScanner-IPSet: begin ---'
MARK_END='# --- AntiScanner-IPSet: end ---'
UNITS=['antiscanner-ipset.service','antiscanner-rules.service','antiscanner-rules.timer','antiscanner-update.service']
MAX=262144
URL='https://gist.githubusercontent.com/sngvy/07cee7ac810c9d222fbebddff8c1d1b8/raw/blacklist.txt'
LIMIT=16*1024*1024


def log(level, msg):
    if len(sys.argv)>1 and sys.argv[1] in ('install','--uninstall'):
        level={'SUCCESS':'OK','WARNING':'WARN'}.get(level,level)
        colors={'INFO':'36','OK':'32','WARN':'33','ERROR':'31'}
        stream=sys.stderr if level in ('WARN','ERROR') else sys.stdout
        color=colors.get(level,'36')
        colored=stream.isatty() and os.environ.get('TERM','dumb')!='dumb' and 'NO_COLOR' not in os.environ
        prefix=f'\033[1;{color}m[{level}]\033[0m' if colored else f'[{level}]'
        print(f'{prefix} {msg}',file=stream,flush=True)
        return
    print(f'{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [{level}] {msg}', flush=True)


# В режиме установки анимируем только неинтерактивные вызовы.
# Плановые обновления и удаление сохраняют прежний формат журнала.
@contextlib.contextmanager
def install_progress(label):
    import threading
    import itertools
    verbose = os.environ.get('INSTALL_VERBOSE') == '1' or os.environ.get('SNOWY_INSTALL_VERBOSE') == '1'
    animate = sys.stdout.isatty() and os.environ.get('TERM', 'dumb') != 'dumb' and 'NO_COLOR' not in os.environ and not verbose
    stopped = threading.Event()
    started = time.monotonic()
    def spin():
        for frame in itertools.cycle('⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'):
            if stopped.is_set(): return
            elapsed = int(time.monotonic() - started)
            print(f'\r\033[K\033[0;36m{frame}\033[0m {label} [{elapsed//60:02d}:{elapsed%60:02d}]', end='', flush=True)
            if stopped.wait(0.12): return
    worker = None
    if animate:
        worker = threading.Thread(target=spin, daemon=True)
        worker.start()
    else:
        print(f'[INFO] {label}...', flush=True)
    success = False
    try:
        yield
        success = True
    finally:
        stopped.set()
        if worker is not None:
            worker.join()
            print('\r\033[K', end='', flush=True)
        print(f'[{"OK" if success else "ERROR"}] {label} ({int(time.monotonic()-started)} с)', flush=True)

def run(*args, data=None, check=True, timeout=90):
    label = None
    if args[0] == 'apt-get':
        label = 'Обновление индексов APT' if args[1] == 'update' else 'Установка зависимостей'
    elif args[0] == 'curl': label = 'Загрузка списка адресов'
    elif args[:2] == ('systemctl', 'daemon-reload'): label = 'Обновление systemd'
    elif args[:2] == ('systemctl', 'enable'): label = 'Включение службы'
    installing = len(sys.argv) > 1 and sys.argv[1] == 'install'
    p = None
    try:
        with install_progress(label) if installing and label and check else contextlib.nullcontext():
            p = subprocess.run([str(x) for x in args], input=data, text=True, capture_output=True, timeout=timeout, env={**os.environ,'LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'})
            if check and p.returncode:
                raise RuntimeError(f'{args[0]} {args[1] if len(args)>1 else ""}: {p.stderr.strip() or p.stdout.strip() or p.returncode}')
            return p
    finally:
        if p is not None and installing and args[0] == 'apt-get' and (p.returncode or os.environ.get('INSTALL_VERBOSE') == '1' or os.environ.get('SNOWY_INSTALL_VERBOSE') == '1'):
            if p.stdout: print(p.stdout, end='', flush=True)
            if p.stderr: print(p.stderr, end='', file=sys.stderr, flush=True)


def safe(p):
    p=Path(p)
    for parent in p.parents:
        if parent.is_symlink():
            raise RuntimeError(f'Символическая ссылка в пути: {parent}')
        if parent.exists() and (not parent.is_dir() or parent.stat().st_uid!=0 or parent.stat().st_mode & 0o022):
            raise RuntimeError(f'Небезопасный каталог: {parent} (владелец или права доступа)')
    if p.is_symlink() or (p.exists() and (not p.is_file() or p.stat().st_nlink != 1 or p.stat().st_uid != 0 or p.stat().st_mode & 0o022)):
        raise RuntimeError(f'Небезопасный файл: {p}')
    return p


def open_log(create=False):
    # /var/log может быть ссылкой или штатным каталогом root:syslog с правами 775.
    # Исключение только для журнала, не для административных файлов.
    parent=LOG.parent
    for p in parent.parents:
        if p.is_symlink() or not p.is_dir() or p.stat().st_uid!=0 or p.stat().st_mode & 0o022:
            raise RuntimeError(f'Небезопасный родитель журнала: {p}')
    if parent.is_symlink() and parent.lstat().st_uid!=0:
        raise RuntimeError(f'Ссылка на каталог журнала не принадлежит root: {parent}')
    real=parent.resolve(strict=True)
    for p in real.parents:
        if not p.is_dir() or p.stat().st_uid!=0 or p.stat().st_mode & 0o022:
            raise RuntimeError(f'Небезопасный родитель журнала: {p}')
    dfd=os.open(real,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(dfd)
        if st.st_uid!=0 or st.st_mode & 0o002:
            raise RuntimeError(f'Небезопасный каталог журнала: {parent}')
        if st.st_mode & 0o020:
            try: group=grp.getgrgid(st.st_gid).gr_name
            except KeyError: group=''
            if group not in ('root','syslog'):
                raise RuntimeError(f'Небезопасная группа каталога журнала: {parent}')
        def validate(st):
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode & 0o022:
                raise RuntimeError(f'Небезопасный файл журнала: {LOG}')
        try: validate(os.stat(LOG.name,dir_fd=dfd,follow_symlinks=False))
        except FileNotFoundError:
            if not create: return None
        flags=os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK
        if create: flags|=os.O_CREAT
        fd=os.open(LOG.name,flags,0o600,dir_fd=dfd)
        try: validate(os.fstat(fd))
        except BaseException:
            os.close(fd); raise
        return fd
    finally: os.close(dfd)


def redirect_log():
    fd=open_log(create=True)
    try:
        sys.stdout.flush(); sys.stderr.flush()
        os.dup2(fd,1); os.dup2(fd,2)
    finally: os.close(fd)


def atomic(p, data, mode=None):
    p=safe(p)
    if isinstance(data,str): data=data.encode()
    if p.exists() and p.read_bytes()==data and (mode is None or stat.S_IMODE(p.stat().st_mode)==mode): return False
    st=p.stat() if p.exists() else None
    fd,tmp=tempfile.mkstemp(prefix='.'+p.name+'.',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            if st: os.fchown(f.fileno(),st.st_uid,st.st_gid)
            os.fchmod(f.fileno(), mode if mode is not None else (stat.S_IMODE(st.st_mode) if st else 0o600))
            f.write(data); f.flush(); os.fsync(f.fileno())
        safe(p); os.replace(tmp,p)
        dfd=os.open(p.parent,os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return True


def ensure_dir(p):
    if p.is_symlink() or any(q.is_symlink() for q in p.parents): raise RuntimeError(f'Небезопасный каталог: {p}')
    p.mkdir(mode=0o700,parents=True,exist_ok=True)
    if not p.is_dir() or p.stat().st_uid!=0 or p.stat().st_mode & 0o022: raise RuntimeError(f'Небезопасный каталог: {p}')
    p.chmod(0o700)


@contextlib.contextmanager
def lock(wait):
    fd=os.open(LOCK,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=0 or s.st_mode & 0o022: raise RuntimeError('Небезопасный lock-файл')
        until=time.monotonic()+wait
        while True:
            try: fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB); break
            except BlockingIOError:
                if time.monotonic()>=until: raise RuntimeError('Другой экземпляр AntiScanner выполняется')
                time.sleep(.2)
        yield
    finally: os.close(fd)


def config():
    values={}
    for line in safe(CONF).read_text().splitlines():
        if not line.strip() or line.lstrip().startswith('#'): continue
        m=re.fullmatch(r'(MODE|TCP_FLAGS|MIN_V4_ENTRIES)=(.*)',line)
        if not m or m[1] in values: raise ValueError('Некорректная конфигурация AntiScanner')
        a=shlex.split(m[2])
        if len(a)!=1: raise ValueError('Некорректное значение конфигурации')
        values[m[1]]=a[0]
    if values.get('MODE') not in ('ufw','iptables') or values.get('TCP_FLAGS') not in ('off','standard','strict'):
        raise ValueError('Некорректный MODE/TCP_FLAGS')
    minimum=values.get('MIN_V4_ENTRIES','10')
    if not re.fullmatch(r'[1-9][0-9]{0,5}',minimum) or int(minimum)>MAX: raise ValueError('Некорректный MIN_V4_ENTRIES')
    return {'mode':values['MODE'],'tcp':values['TCP_FLAGS'],'min4':int(minimum)}


def block_net(s):
    if '%' in s: raise ValueError('Зона интерфейса в списке не допускается')
    n=ipaddress.ip_network(s,strict=False)
    if n.prefixlen < (8 if n.version==4 else 16): raise ValueError(f'Слишком широкая сеть: {n}')
    multicast=ipaddress.ip_network('224.0.0.0/4' if n.version==4 else 'ff00::/8')
    if n.overlaps(multicast): raise ValueError(f'Multicast в списке источников: {n}')
    return n


def parse_list(raw):
    if len(raw.encode())>LIMIT: raise ValueError('Слишком большой список')
    out={4:set(),6:set()}
    for i,line in enumerate(raw.splitlines(),1):
        s=line.partition('#')[0].strip()
        if not s: continue
        try: n=block_net(s)
        except ValueError as e: raise ValueError(f'Строка {i}: {e}') from e
        out[n.version].add(str(n))
        if len(out[n.version])>MAX: raise ValueError('Превышен размер ipset')
    return out


def canonical_json(obj): return json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':'))
def digest(obj): return hashlib.sha256(canonical_json(obj).encode()).hexdigest()


def bundle_targets(obj,cfg=None):
    if not isinstance(obj,dict) or obj.get('schema')!=2 or obj.get('url')!=URL: raise ValueError('Неверный снимок AntiScanner')
    if type(obj.get('checked_at')) is not int or not 0<obj['checked_at']<=time.time()+900: raise ValueError('Неверная дата снимка')
    feed=obj['feed']
    if not isinstance(feed,dict) or not isinstance(feed.get('raw'),str) or not isinstance(feed.get('modified',''),str): raise ValueError('Неверный формат снимка')
    if obj.get('sha256')!=digest(feed): raise ValueError('Контрольная сумма снимка не совпадает')
    out=parse_list(feed['raw'])
    if len(out[4])<(cfg['min4'] if cfg else 1): raise ValueError('Недостаточно IPv4-адресов')
    return out,obj['checked_at']


def read_bundle():
    if not safe(CURRENT).exists(): return None
    if CURRENT.stat().st_size>4*LIMIT: raise ValueError('Слишком большой снимок')
    obj=json.loads(CURRENT.read_text()); bundle_targets(obj); return obj


def fetch(url,old=None):
    # Условный запрос только для того же источника и режима; 304 допустим лишь при наличии проверенного тела.
    with tempfile.TemporaryDirectory(prefix='antiscanner-http-') as d:
        body=Path(d)/'body'; headers=Path(d)/'headers'
        args=['curl','-fsSL','--compressed','--proto','=https','--proto-redir','=https','--connect-timeout','15','--max-time','60','--max-filesize',str(LIMIT),'-A','AntiScanner/2.0','-D',headers,'-o',body,'-w','%{http_code}']
        modified=(old or {}).get('modified','')
        if modified and re.fullmatch(r'[A-Za-z0-9 ,:+-]{1,80}',modified): args+=['-H','If-Modified-Since: '+modified]
        status=run(*args,url,timeout=75).stdout.strip()
        if status=='304' and old: return old.copy()
        if status!='200' or not body.is_file() or not 0<body.stat().st_size<=LIMIT: raise RuntimeError(f'Некорректный HTTP-ответ: {status}')
        # После перенаправлений используем только заголовки конечного ответа.
        last=headers.read_text(errors='replace').replace('\r\n','\n').strip().split('\n\n')[-1]
        m=re.search(r'^Last-Modified:\s*([^\n]+)$',last,re.I|re.M)
        return {'raw':body.read_text(),'modified':m[1].strip() if m else ''}


def download(cfg,old):
    now=int(time.time()); attempt=STATE/'last-attempt'
    if safe(attempt).exists():
        last=int(attempt.read_text().strip())
        if 0<=now-last<3600:
            if not old: raise RuntimeError('Повторная загрузка разрешена через час; снимка нет')
            bundle_targets(old,cfg); log('INFO','Загрузка пропущена: интервал 3600 секунд'); return old
    atomic(attempt,str(now)+'\n')
    feed=fetch(URL,old['feed'] if old else None)
    obj={'schema':2,'url':URL,'checked_at':now,'feed':feed,'sha256':digest(feed)}
    new,_=bundle_targets(obj,cfg)
    if old: before,_=bundle_targets(old)
    else:
        have=names()
        before={v:(parse_set(run('ipset','save',SETS[v]).stdout,v) if SETS[v] in have else set()) for v in (4,6)}
        if safe(LEGACY).exists():
            # Сравниваем с сохранённой парой, если она корректна; повреждённый старый снимок не исполняем.
            try:
                saved=legacy_lists(cfg)
                for v in (4,6):
                    if len(saved[v])>len(before[v]): before[v]=saved[v]
            except (ValueError,RuntimeError) as e: log('WARNING',f'Старый снимок не принят: {e}')
    for v in (4,6):
        if len(new[v])*2<len(before[v]): raise ValueError(f'IPv{v}: список сократился более чем вдвое ({len(before[v])} -> {len(new[v])})')
    return obj


def family(k): return int(str(k)[-1])
def set_type(k): return 'hash:net'
def parse_set(text,k,name=None):
    name=name or SETS[k]; out=set(); created=False
    for line in text.splitlines():
        a=shlex.split(line)
        if not a: continue
        if a[:2]==['create',name]:
            if created or a[2:3]!=[set_type(k)] or 'family' not in a or a[a.index('family')+1]!=('inet' if family(k)==4 else 'inet6') or any(x in a for x in ('timeout','counters','comment','skbinfo','netmask','bitmask')): raise ValueError(f'Несовместимый тип ipset {name}')
            created=True
        elif a[:2]==['add',name] and len(a)==3 and created:
            # Для уже существующего набора читаем даже старые диапазоны, которые новый источник не допускает.
            n=ipaddress.ip_network(a[2],strict=True)
            if n.version!=family(k): raise ValueError(f'Неверное семейство {name}')
            out.add(str(n))
        else: raise ValueError(f'Неизвестная запись ipset {name}')
    if not created: raise ValueError(f'Отсутствует create {name}')
    return out


def names(): return set(run('ipset','list','-n').stdout.splitlines())
def live_sets():
    have=names(); return {k:parse_set(run('ipset','save',n).stdout,k) if n in have else None for k,n in SETS.items()}
def create(n,k):
    run('ipset','create',n,set_type(k),'family','inet' if family(k)==4 else 'inet6','hashsize','1024','maxelem',MAX)


@contextlib.contextmanager
def set_transaction(target):
    # Сначала готовим ВСЕ временные наборы; старые содержатся в них до фиксации файлов/правил.
    old=live_sets(); temps={}; swapped=[]; created=[]; preserve=set()
    try:
        for k in SETS:
            if old[k] is None: create(SETS[k],k); created.append(k)
            if old[k]==target[k] or old[k] is None and not target[k]: continue
            t=f'as{family(k)}_{os.getpid()}_{os.urandom(3).hex()}'
            create(t,k); temps[k]=t
            if target[k]: run('ipset','restore',data=''.join(f'add {t} {x}\n' for x in sorted(target[k])))
            if parse_set(run('ipset','save',t).stdout,k,t)!=target[k]: raise RuntimeError(f'Не подтверждён временный набор {t}')
        for k in (4,6):
            if k in temps: run('ipset','swap',temps[k],SETS[k]); swapped.append(k)
        if live_sets()!=target: raise RuntimeError('Проверка содержимого ipset не пройдена')
        yield
    except BaseException:
        for k in reversed(swapped):
            try: run('ipset','swap',temps[k],SETS[k])
            except Exception as e: preserve.add(temps[k]); log('ERROR',f'Откат {SETS[k]} не удался: {e}; старый набор {temps[k]} сохранён')
        for k in reversed(created):
            try: run('ipset','destroy',SETS[k])
            except Exception as e: log('ERROR',f'Не удалён новый набор {SETS[k]}: {e}')
        raise
    finally:
        for t in temps.values():
            if t not in preserve:
                try: run('ipset','destroy',t)
                except Exception as e: log('WARNING',f'Не удалён временный набор {t}: {e}')


def legacy_lists(cfg):
    if not safe(LEGACY).exists(): raise RuntimeError('Нет согласованного снимка AntiScanner')
    rows=LEGACY.read_text().splitlines(); out={}
    for v in (4,6):
        text='\n'.join(l for l in rows if l.split()[:2] in (['create',SETS[v]],['add',SETS[v]]))
        out[v]=parse_set(text,v)
        if any(str(block_net(n))!=n for n in out[v]): raise ValueError('Некорректный диапазон старого снимка')
    if len(out[4])<cfg['min4']: raise ValueError('Старый снимок пуст или неполон')
    log('WARNING','Используется старый снимок; его актуальность не подтверждена')
    return out


# Правила AntiScanner находятся только в filter/INPUT (или ufw-before-input).
# Сравниваем TCP-флаги семантически: iptables -S выводит маску в своём порядке.
FLAGS=('FIN','SYN','RST','PSH','ACK','URG')
FLAG_RULES=[('ALL','NONE'),('ALL','FIN,URG,PSH'),('SYN,RST','SYN,RST'),('SYN,FIN','SYN,FIN')]
OLD_FLAGS=FLAG_RULES+[('ALL','ALL'),('ALL','SYN,RST,ACK,FIN,URG')]
TCP_MARKS={'# --- AntiScanner-TCP-Flags: начало ---':'begin','# --- AntiScanner-TCP-Flags: конец ---':'end'}
CHAINS=(CHAIN,TCP_CHAIN)
def hook(v,mode): return 'INPUT' if mode=='iptables' else ('ufw-before-input' if v==4 else 'ufw6-before-input')
def drop(n): return ['-m','set','--match-set',n,'src','-j','DROP']
def chain_rules(v): return [drop(SETS[v])]
def flagmask(s):
    a=set(FLAGS) if s=='ALL' else set() if s=='NONE' else set(s.split(','))
    if not a<=set(FLAGS): raise ValueError('Неизвестный TCP-флаг')
    return ','.join(f for f in FLAGS if f in a) or 'NONE'
def canonical_rule(a):
    a=list(a)
    if a[:4]==['-p','tcp','-m','tcp']: del a[2:4]
    if '--tcp-flags' in a and a[:2]==['-p','tcp']:
        i=a.index('--tcp-flags'); a[i+1:i+3]=[flagmask(x) for x in a[i+1:i+3]]
    if a==['-p','tcp','!','--tcp-flags','FIN,SYN,RST,ACK','SYN','-m','conntrack','--ctstate','NEW','-j','DROP']:
        a=['-p','tcp','!','--syn','-m','conntrack','--ctstate','NEW','-j','DROP']
    return a

def flag_rule(mask,value): return canonical_rule(['-p','tcp','--tcp-flags',mask,value,'-j','DROP'])
STRICT=['-p','tcp','!','--syn','-m','conntrack','--ctstate','NEW','-j','DROP']
def tcp_rules(mode): return [] if mode=='off' else [flag_rule(*x) for x in FLAG_RULES]+([STRICT] if mode=='strict' else [])
def known_tcp(a): return canonical_rule(a) in [flag_rule(*x) for x in OLD_FLAGS]+[STRICT]
def old_source(a,v):
    # Старые цепочки содержали правила по одному адресу. Не принимаем другие действия/матчи.
    if len(a) not in (4,8) or a[0]!='-s' or a[-2:]!=['-j','DROP']: return False
    if len(a)==8 and a[2:6]!=['-m','comment','--comment','AntiScanner-Block']: return False
    try: return ipaddress.ip_network(a[1],strict=False).version==v
    except ValueError: return False

def related(v,c,a): return c in CHAINS or any(x in a for x in (*CHAINS,SETS[v]))
def allowed_link(v,c,a):
    if c not in ('INPUT',hook(v,'ufw')): return False
    a=canonical_rule(a)
    return a in (['-j',CHAIN],['-p','tcp','-j',TCP_CHAIN],drop(SETS[v]))
def ipcmd(v): return 'iptables' if v==4 else 'ip6tables'
def read_rules(v):
    chains=set(); rules={}
    for line in run(ipcmd(v),'-w','10','-t','filter','-S').stdout.splitlines():
        a=shlex.split(line)
        if a[:1] in (['-P'],['-N']): chains.add(a[1]); rules.setdefault(a[1],[])
        elif a[:1]==['-A']: rules.setdefault(a[1],[]).append(a[2:])
    return chains,rules

def owned(v,chains,rules,old_ufw_flags=()):
    # Прямые старые TCP-правила UFW удаляем только при подтверждённых маркерах в файле.
    links={}; rr={}
    for c in CHAINS:
        if c in chains:
            rr[c]=[canonical_rule(a) for a in rules.get(c,[])]
            for a in rr[c]:
                if c==CHAIN and (a in chain_rules(v) or old_source(a,v)): continue
                if c==TCP_CHAIN and known_tcp(a): continue
                raise ValueError(f'Чужое правило в {c} IPv{v}: {a}')
    # Не удаляем чужие одинаковые TCP-правила: только число подтверждённых старых записей.
    remaining=list(old_ufw_flags)
    users=list(LEGACY_USERS[v])
    # При дублировании прямых правил их принадлежность нельзя установить по -S.
    for expected,h,normalize in ((remaining,hook(v,'ufw'),canonical_rule),(users,user_hook(v),lambda a:user_rule(v,a))):
        for a in expected:
            if sum(normalize(x)==a for x in rules.get(h,[]))>expected.count(a): raise ValueError(f'Неоднозначный дубль старого правила IPv{v}: {a}')
    for c,rows in rules.items():
        if c in CHAINS: continue
        for i,a in enumerate(rows,1):
            n=canonical_rule(a)
            if allowed_link(v,c,a): links.setdefault(c,[]).append((i,n))
            elif c==hook(v,'ufw') and n in remaining:
                remaining.remove(n); links.setdefault(c,[]).append((i,n))
            elif c==user_hook(v) and user_rule(v,a) in users:
                n=user_rule(v,a); users.remove(n); links.setdefault(c,[]).append((i,n))
            elif related(v,c,a): raise ValueError(f'Неизвестная ссылка AntiScanner IPv{v}: {c} {shlex.join(a)}')
    return rr,links

# При миграции эта информация используется только в текущем процессе установщика.
LEGACY_FLAGS={4:[],6:[]}

LEGACY_USERS={4:[],6:[]}

def user_hook(v): return 'ufw-user-input' if v==4 else 'ufw6-user-input'
def user_rule(v,a):
    if len(a)!=4 or a[0]!='-s' or a[2:]!=['-j','DROP']: return None
    try: n=ipaddress.ip_network(a[1],strict=False)
    except ValueError: return None
    return ['-s',str(n),'-j','DROP'] if n.version==v else None

def edit_user_file(text,v):
    lines=text.splitlines(keepends=True); out=[]; removed=[]; i=0
    tag='AntiScanner-Block'; tags={tag,tag.encode().hex()}
    while i<len(lines):
        line=lines[i]; s=line.strip()
        if not s.startswith('### tuple ###'):
            out.append(line); i+=1; continue
        tail=s.split()[3:]; mark=tail[-1] if tail else ''
        if not mark.startswith('comment=') or mark[8:] not in tags:
            out.append(line); i+=1; continue
        if len(tail)!=8 or tail[:3]!=['deny','any','any'] or tail[4]!='any' or tail[6]!='in':
            raise ValueError('Неоднозначный старый tuple AntiScanner')
        dst=ipaddress.ip_network(tail[3]); src=ipaddress.ip_network(tail[5],strict=False)
        if dst.version!=v or dst.prefixlen!=0 or src.version!=v or not src.prefixlen: raise ValueError('Неоднозначный старый адрес AntiScanner')
        if i+1>=len(lines): raise ValueError('Нет правила после tuple AntiScanner')
        row=shlex.split(lines[i+1]); a=user_rule(v,row[2:])
        if row[:2]!=['-A',user_hook(v)] or a!=['-s',str(src),'-j','DROP']: raise ValueError('Tuple AntiScanner не соответствует правилу')
        removed.append(a); i+=2
    # Запрещаем удаление по совпадению, если точно такое же правило осталось чужим.
    for line in out:
        if line.lstrip().startswith('-A '):
            row=shlex.split(line)
            if row[:2]==['-A',user_hook(v)] and user_rule(v,row[2:]) in removed: raise ValueError('Совпадающее чужое UFW-правило; требуется ручная миграция')
    return ''.join(out),removed

def snapshot_rules(): return {v:owned(v,*read_rules(v),LEGACY_FLAGS[v]) for v in (4,6)}
def desired(v,cfg):
    h=hook(v,cfg['mode']); rr={CHAIN:chain_rules(v)}; links=[(1,['-j',CHAIN])]
    if cfg['tcp']!='off': rr[TCP_CHAIN]=tcp_rules(cfg['tcp']); links.append((2,['-p','tcp','-j',TCP_CHAIN]))
    return rr,{h:links}

def render(a):
    # Только известные аргументы; комментарий старой цепочки не содержит пробелов.
    return ' '.join(a)

def apply_rules(v,target):
    current=owned(v,*read_rules(v),LEGACY_FLAGS[v])
    if current==target: return
    rr,links=current; newrr,newlinks=target
    lines=['*filter']
    for c in newrr:
        if c not in rr: lines.append(':'+c+' - [0:0]')
    for c,items in links.items():
        for _,a in items: lines.append('-D '+c+' '+render(a))
    for c in rr:
        if c not in newrr or rr[c]!=newrr[c]: lines.append('-F '+c)
    for c,rows in newrr.items():
        if rr.get(c)!=rows: lines.extend('-A '+c+' '+render(a) for a in rows)
    for c in rr:
        if c not in newrr: lines.append('-X '+c)
    for c,items in newlinks.items():
        for pos,a in items: lines.append(f'-I {c} {pos} '+render(a))
    lines.append('COMMIT'); data='\n'.join(lines)+'\n'
    run(ipcmd(v)+'-restore','-w','10','--noflush','--test',data=data)
    run(ipcmd(v)+'-restore','-w','10','--noflush',data=data)
    if owned(v,*read_rules(v),LEGACY_FLAGS[v])!=target: raise RuntimeError(f'Правила IPv{v} не подтверждены')


def restore_rules(old):
    errs=[]
    for v,state in old.items():
        try: apply_rules(v,state)
        except Exception as e: errs.append(str(e))
    if errs: raise RuntimeError('; '.join(errs))


def ufw_active():
    if not shutil.which('ufw'): return False
    p=run('ufw','status'); return p.stdout.startswith('Status: active')
def check_ufw(cfg):
    if cfg['mode']!='ufw': return
    if not ufw_active(): raise RuntimeError('UFW не активен; автоматически не включаю')
    for v in (4,6):
        chains,rules=read_rules(v); h=hook(v,'ufw')
        if h not in chains or ['-j',h] not in rules.get('INPUT',[]): raise RuntimeError(f'Нет активного перехода INPUT -> {h}; проверьте IPv{v} UFW')


def ensure_rules(cfg):
    check_ufw(cfg); old=snapshot_rules()
    try:
        for v in (4,6):
            want=desired(v,cfg)
            # Не конкурируем с IPSUM/TORGuard за первую позицию при их периодической проверке.
            h=hook(v,cfg['mode']); rows=read_rules(v)[1].get(h,[]); pos=1
            for a in rows:
                if a in (['-j','IPSUM-BLOCK'],['-j','TORGUARD-BLOCK']): pos+=1
                else: break
            if pos>1: want=(want[0],{h:[(i+pos-1,a) for i,a in want[1][h]]})
            apply_rules(v,want)
    except BaseException:
        try: restore_rules(old)
        except Exception as e: log('ERROR',f'Неполный откат правил: {e}')
        raise


def edit_file(text,v,ufw=False,install_ufw=False,cfg=None,collect=False):
    # Не удаляем COMMIT или посторонние строки между маркерами.
    out=[]; table=None; marked=None; filters=0; legacy_flags=list(LEGACY_FLAGS[v]); legacy_users=list(LEGACY_USERS[v])
    for line in text.splitlines(keepends=True):
        s=line.strip(); mark=None
        if s==MARK_BEGIN: mark=('ipset','begin')
        if s==MARK_END: mark=('ipset','end')
        if s in TCP_MARKS: mark=('tcp',TCP_MARKS[s])
        if mark:
            if not ufw or table!='filter' or (mark[1]=='begin' and marked) or (mark[1]=='end' and marked!=mark[0]): raise ValueError('Некорректный маркер AntiScanner')
            marked=mark[0] if mark[1]=='begin' else None; continue
        if s.startswith('*'):
            if marked or table is not None: raise ValueError('Незакрытая секция файрвола')
            table=s[1:]; filters+=table=='filter'
        if s=='COMMIT':
            if marked or table is None: raise ValueError('Некорректный COMMIT')
            table=None
        own=False
        if any(s.startswith(':'+c+' ') for c in CHAINS):
            if table!='filter' or not re.fullmatch(r':(?:SCANNERS-BLOCK|TCP-FLAGS-PROTECT) - \[\d+:\d+\]',s): raise ValueError('Неизвестная декларация AntiScanner')
            own=True
        elif s.startswith('-A '):
            a=shlex.split(s); c=a[1]; rule=canonical_rule(a[2:])
            if marked=='tcp' and table=='filter' and c==hook(v,'ufw') and known_tcp(rule):
                own=True
                if collect: LEGACY_FLAGS[v].append(rule)
            elif related(v,c,rule):
                if table!='filter' or not (allowed_link(v,c,rule) or c==CHAIN and (rule in chain_rules(v) or old_source(rule,v)) or c==TCP_CHAIN and known_tcp(rule)): raise ValueError(f'Неизвестное сохранённое правило AntiScanner: {s}')
                own=True
            elif not ufw and table=='filter' and c==hook(v,'ufw') and rule in legacy_flags: legacy_flags.remove(rule); own=True
            elif not ufw and table=='filter' and c==user_hook(v) and user_rule(v,rule) in legacy_users: legacy_users.remove(user_rule(v,rule)); own=True
        if marked and not own and s: raise ValueError('Посторонняя строка в блоке AntiScanner')
        if not own and not marked: out.append(line)
    if marked or table is not None: raise ValueError('Незакрытая секция/маркер файрвола')
    if install_ufw:
        if filters!=1: raise ValueError('Требуется одна секция filter в UFW')
        start=next(i for i,l in enumerate(out) if l.strip()=='*filter'); end=next(i for i in range(start+1,len(out)) if out[i].strip()=='COMMIT')
        h=hook(v,'ufw')
        if not any(l.startswith(':'+h+' ') for l in out[start:end]): raise ValueError(f'Нет цепочки {h}')
        pos=next((i for i in range(start+1,end) if out[i].lstrip().startswith('-A ')),end)
        rr,links=desired(v,cfg)
        block=[':'+c+' - [0:0]\n' for c in rr]+[MARK_BEGIN+'\n']
        block+=['-A '+h+' '+render(a)+'\n' for _,a in links[h]]
        for c,rows in rr.items(): block+=['-A '+c+' '+render(a)+'\n' for a in rows]
        block+=[MARK_END+'\n']; out[pos:pos]=block
    return ''.join(out)


def target_from(cfg,obj=None):
    if obj is None: obj=read_bundle()
    if obj is None: out=legacy_lists(cfg)
    else:
        out,ts=bundle_targets(obj,cfg)
        if time.time()-ts>48*3600: log('WARNING','Список старше 48 часов; сохраняю предыдущую защиту')
    return out


def restore(cfg):
    # Создаём недостающие наборы до загрузки правил UFW; ошибки снимка не скрываем.
    have=names()
    for k,n in SETS.items():
        if n not in have: create(n,k)
    target=target_from(cfg)
    with set_transaction(target): pass


def set_size(k):
    text=run('ipset','list','-t',SETS[k]).stdout
    m=re.search(r'^Number of entries:\s*(\d+)\s*$',text,re.M)
    if not m: raise ValueError('Не удалось получить размер '+SETS[k])
    return int(m[1])


def heal(cfg):
    target=target_from(cfg); have=names()
    # Быстрая проверка численности; периодически делаем точную сверку, не выгружая ipset каждые две минуты.
    audit=STATE/'last-audit'; now=int(time.time()); last=int(safe(audit).read_text().strip()) if audit.exists() else 0
    full=now-last>=3600 or now<last
    if any(n not in have for n in SETS.values()) or any(set_size(k)!=len(target[k]) for k in SETS) or full:
        with set_transaction(target): ensure_rules(cfg)
        atomic(audit,str(now)+'\n')
    else: ensure_rules(cfg)


def refresh(cfg):
    old=read_bundle()
    try: obj=download(cfg,old)
    except Exception:
        # Ошибка скачивания не лишает защиты; отдельно проверяем действующие правила.
        try: heal(cfg)
        except Exception as e: log('ERROR',f'Восстановление прежней защиты: {e}')
        raise
    target=bundle_targets(obj,cfg)[0]
    oldrules=snapshot_rules(); oldbytes=safe(CURRENT).read_bytes() if CURRENT.exists() else None
    with set_transaction(target):
        try:
            ensure_rules(cfg); atomic(CURRENT,canonical_json(obj)+'\n')
        except BaseException:
            try:
                if oldbytes is None: safe(CURRENT).unlink(missing_ok=True)
                else: atomic(CURRENT,oldbytes)
            except Exception as e: log('ERROR',f'Откат снимка: {e}')
            try: restore_rules(oldrules)
            except Exception as e: log('ERROR',f'Откат правил: {e}')
            raise
    log('SUCCESS',f'AntiScanner: IPv4={len(target[4])}, IPv6={len(target[6])}, режим={cfg["mode"]}, TCP={cfg["tcp"]}')


def enabled(u): return run('systemctl','is-enabled','--quiet',u,check=False).returncode==0
def active(u): return run('systemctl','is-active','--quiet',u,check=False).returncode==0

def cron_read():
    p=run('crontab','-l',check=False)
    if p.returncode and 'no crontab' not in p.stderr.lower(): raise RuntimeError('Не удалось прочитать crontab')
    return None if p.returncode else p.stdout

def cron_new(old):
    out=[]; escaped=re.escape(str(UPDATER)); lg="(?:"+"|".join(re.escape(str(p)) for p in (LOG,STATE/'antiscanner_update.log'))+")"
    known=rf'\s*20\s+3\s+\*\s+\*\s+\*\s+{escaped}(?:\s+update(?:-log)?)?(?:\s+>>\s*{lg}\s+2>&1)?\s*'
    for line in (old or '').splitlines():
        if line.lstrip().startswith('#') or str(UPDATER) not in line: out.append(line)
        elif not re.fullmatch(known,line): raise ValueError(f'Неизвестное задание AntiScanner: {line}')
    out.append(f'20 3 * * * {UPDATER} update-log')
    return '\n'.join(out)+'\n'


def unit_texts():
    return {UNITS[0]:f'''[Unit]
Description=Restore AntiScanner sets before firewall
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target ufw.service netfilter-persistent.service iptables.service ip6tables.service shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={UPDATER} restore
TimeoutStartSec=240
[Install]
WantedBy=multi-user.target
''',UNITS[1]:f'''[Unit]
Description=Check AntiScanner firewall rules
After={UNITS[0]} ufw.service netfilter-persistent.service iptables.service ip6tables.service
[Service]
Type=oneshot
ExecStart={UPDATER} ensure-rules
TimeoutStartSec=240
[Install]
WantedBy=multi-user.target
''',UNITS[2]:'''[Unit]
Description=Check AntiScanner protection every two minutes
[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
AccuracySec=15s
Unit=antiscanner-rules.service
[Install]
WantedBy=timers.target
''',UNITS[3]:f'''[Unit]
Description=Update AntiScanner on boot
After=network-online.target {UNITS[0]} {UNITS[1]}
Wants=network-online.target
[Service]
Type=oneshot
ExecStart={UPDATER} update
TimeoutStartSec=300
[Install]
WantedBy=multi-user.target
'''}


def ask_config():
    prev=None
    if safe(CONF).exists(): prev=config()
    elif safe(UPDATER).exists():
        text=UPDATER.read_text(); m=re.search(r'^MODE="(ufw|iptables)"',text,re.M)
        if m: prev={'mode':m[1],'tcp':'strict','min4':10}
    default=prev['mode'] if prev else ('ufw' if ufw_active() else 'iptables')
    print('Область блокировки: входящий IPv4/IPv6\n\n  1. UFW\n  2. iptables (FILTER)\n')
    choice=input(f'Выберите файрвол [1–2, Enter = {1 if default=="ufw" else 2}]: ').strip() or ('1' if default=='ufw' else '2')
    if choice not in ('1','2'): raise ValueError('Неверный режим')
    default=prev['tcp'] if prev else 'standard'
    print('off — только IP-список; standard — аномальные TCP-флаги; strict — дополнительно NEW без SYN')
    tcp=input(f'Режим TCP-защиты [off/standard/strict, Enter = {default}]: ').strip() or default
    if tcp not in ('off','standard','strict'): raise ValueError('Неверный режим TCP-защиты')
    cfg={'mode':'ufw' if choice=='1' else 'iptables','tcp':tcp,'min4':prev['min4'] if prev else 10}
    log('INFO','Перед применением правил убедитесь в доступности консоли VPS.')
    boot=enabled(UNITS[3]) if (UNIT/UNITS[3]).exists() else input('Скачивать список при загрузке VPS? [y/N]: ').lower()=='y'
    return cfg,boot


def install_self(source):
    cfg,boot=ask_config(); check_ufw(cfg)
    fd=open_log()
    if fd is not None: os.close(fd)
    ensure_dir(CONF_DIR/'backup'); backup=Path(tempfile.mkdtemp(prefix='install.',dir=CONF_DIR/'backup'))
    ufw_paths={v:Path('/etc/ufw/before.rules' if v==4 else '/etc/ufw/before6.rules') for v in (4,6)}
    persist={v:Path(f'/etc/iptables/rules.v{v}') for v in (4,6)}
    userpaths={v:Path('/etc/ufw/user.rules' if v==4 else '/etc/ufw/user6.rules') for v in (4,6)}
    paths=[UPDATER,CONF,CURRENT,ROTATE]+[UNIT/u for u in UNITS]+list(ufw_paths.values())+list(persist.values())+list(userpaths.values())
    snapshots={}; modified=[]
    for p in paths:
        safe(p)
        if p.exists():
            snapshots[p]=(p.read_bytes(),stat.S_IMODE(p.stat().st_mode)); shutil.copy2(p,backup/str(p).replace('/','_'))
        else: snapshots[p]=None
    oldenabled={u:enabled(u) for u in UNITS}; oldactive={u:active(u) for u in UNITS}
    oldcron=cron_read() if shutil.which('crontab') else None
    atomic(backup/'crontab',oldcron or '')
    for v in (4,6):
        cmd=ipcmd(v)+'-save'
        if shutil.which(cmd): atomic(backup/(cmd+'.txt'),run(cmd).stdout)
    if shutil.which('ipset'): atomic(backup/'ipset.save',run('ipset','save').stdout)
    log('INFO',f'Резервные копии: {backup}')
    missing=[p for p,cmd in [('ipset','ipset'),('iptables','iptables'),('curl','curl'),('logrotate','logrotate'),('cron','crontab')] if not shutil.which(cmd)]
    if missing:
        run('apt-get','update','-qq',timeout=600); run('apt-get','install','-y','--no-install-recommends',*missing,timeout=600)
    for cmd in ('ipset','iptables','ip6tables','iptables-restore','ip6tables-restore','curl','systemctl','systemd-analyze','crontab','logrotate'):
        if not shutil.which(cmd): raise RuntimeError(f'Нет команды {cmd}')
    if 'cron' in missing: run('systemctl','enable','--now','cron.service')
    if not active('cron.service') or not enabled('cron.service'): raise RuntimeError('Cron должен быть активен и включён')
    crontext=cron_new(oldcron); changes={}
    for v in (4,6):
        p=userpaths[v]
        if p.exists():
            text,removed=edit_user_file(p.read_text(),v); LEGACY_USERS[v]=removed
            if removed: changes[p]=(v,text,True)
        p=ufw_paths[v]
        if p.exists(): changes[p]=(v,edit_file(p.read_text(),v,True,cfg['mode']=='ufw',cfg,collect=True),True)
        elif cfg['mode']=='ufw': raise RuntimeError(f'Нет {p}')
        p=persist[v]
        if p.exists(): changes[p]=(v,edit_file(p.read_text(),v),False)
    oldrules=snapshot_rules()
    old=read_bundle()
    try: obj=download(cfg,old)
    except Exception as e:
        if not old: raise
        bundle_targets(old,cfg); obj=old; log('WARNING',f'Загрузка не удалась, используется проверенный снимок: {e}')
    target=bundle_targets(obj,cfg)[0]
    cron_changed=False; unit_changes=False; rules_changed=False
    def write(p,data,mode=None):
        if p not in modified:
            current=safe(p).read_bytes() if p.exists() else None
            expected=snapshots[p][0] if snapshots[p] is not None else None
            if current!=expected: raise RuntimeError(f'Файл изменился параллельно: {p}')
            modified.append(p)
        atomic(p,data,mode)
    with set_transaction(target):
        try:
            for p,(v,data,ufw) in changes.items():
                if p.read_text()!=data:
                    args=[ipcmd(v)+'-restore','-w','10','--test']+(['--noflush'] if ufw else [])
                    run(*args,data=data)
            rules_changed=True; ensure_rules(cfg)
            for p,(v,data,ufw) in changes.items():
                if data!=p.read_text(): write(p,data)
            write(CONF,f'# Конфигурация AntiScanner. Не исполняется как shell.\nMODE={cfg["mode"]}\nTCP_FLAGS={cfg["tcp"]}\nMIN_V4_ENTRIES={cfg["min4"]}\n',0o600)
            write(CURRENT,canonical_json(obj)+'\n',0o600); write(UPDATER,source,0o700)
            fd=open_log(create=True); os.close(fd)
            write(ROTATE,f'{LOG} {{\n    daily\n    rotate 7\n    missingok\n    notifempty\n    compress\n    delaycompress\n    su root root\n    create 0600 root root\n}}\n',0o644)
            # Не запускаем oneshot под общей блокировкой. Таймер может поставить задачу в очередь.
            texts=unit_texts()
            with tempfile.TemporaryDirectory(prefix='antiscanner-units-') as d:
                for u,data in texts.items(): (Path(d)/u).write_text(data)
                run('systemd-analyze','verify',*[Path(d)/u for u in UNITS])
            unit_changes=True
            for u,data in texts.items():
                if u!=UNITS[3] or boot or (UNIT/u).exists(): write(UNIT/u,data,0o644)
            run('systemctl','daemon-reload')
            for u in UNITS[:3]+([UNITS[3]] if boot else []): run('systemctl','enable',u)
            if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
            cron_changed=True; run('crontab','-',data=crontext)
            if cron_read()!=crontext: raise RuntimeError('Cron не подтверждён')
            if not all(enabled(u) for u in UNITS[:3]+([UNITS[3]] if boot else [])): raise RuntimeError('Автозапуск не подтверждён')
            ensure_rules(cfg)
            if live_sets()!=target: raise RuntimeError('Итоговая проверка наборов не пройдена')
            run('systemctl','start',UNITS[2])
            if not active(UNITS[2]): raise RuntimeError('Таймер не активен')
        except BaseException:
            log('ERROR','Установка не завершена; откатываю изменения')
            failures=[]
            def attempt(fn):
                try: fn()
                except Exception as e: failures.append(str(e))
            if unit_changes:
                if not oldactive[UNITS[2]]: attempt(lambda:run('systemctl','stop',UNITS[2]))
                for u in UNITS:
                    if not oldenabled[u] and (UNIT/u).exists(): attempt(lambda u=u:run('systemctl','disable',u))
            if cron_changed: attempt(lambda:run('crontab','-r') if oldcron is None else run('crontab','-',data=oldcron))
            if rules_changed: attempt(lambda:restore_rules(oldrules))
            for p in reversed(modified):
                def undo(p=p):
                    if snapshots[p] is None: safe(p).unlink(missing_ok=True)
                    else: atomic(p,*snapshots[p])
                attempt(undo)
            if unit_changes:
                attempt(lambda:run('systemctl','daemon-reload'))
                for u in UNITS:
                    if oldenabled[u]: attempt(lambda u=u:run('systemctl','enable',u))
                if oldactive[UNITS[2]]: attempt(lambda:run('systemctl','start',UNITS[2]))
            if failures: log('ERROR','Неполный откат: '+'; '.join(failures))
            log('INFO',f'Резервные копии сохранены: {backup}; пакеты APT не удаляются')
            raise
    log('SUCCESS',f'AntiScanner настроен: IPv4={len(target[4])}, IPv6={len(target[6])}, режим={cfg["mode"]}')
    purge_tree(backup)
    log('INFO','Обновление ежедневно в 03:20; временная копия успешной установки удалена')


def purge_tree(path, remove=True):
    if path.is_symlink(): raise RuntimeError(f'Небезопасный каталог {path}')
    if not path.exists(): return
    if not path.is_dir() or path.stat().st_uid!=0 or path.stat().st_mode & 0o022:
        raise RuntimeError(f'Небезопасный каталог {path}')
    # mountinfo обнаруживает также bind-mount на том же устройстве.
    mounts={Path(re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),row.split()[4])) for row in Path('/proc/self/mountinfo').read_text().splitlines()}
    for item in mounts:
        if item==path or path in item.parents: raise RuntimeError(f'Точка монтирования {item}')
    if remove: shutil.rmtree(path)


def purge_artifacts():
    # Тот же допустимый каталог, что и при записи журнала.
    fd=open_log(create=False)
    if fd is not None: os.close(fd)
    real=LOG.parent.resolve(strict=True)
    dfd=os.open(real,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for name in os.listdir(dfd):
            if name!=LOG.name and not re.fullmatch(re.escape(LOG.name)+r'\.[0-9]+(?:\.gz)?',name): continue
            st=os.stat(name,dir_fd=dfd,follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_nlink!=1 or st.st_mode & 0o022:
                raise RuntimeError(f'Небезопасный журнал: {name}')
            os.unlink(name,dir_fd=dfd)
    finally: os.close(dfd)
    for path in (CONF_DIR,):
        purge_tree(path)


def uninstall_self():
    # Только современная установка: не угадываем принадлежность старых файлов.
    if safe(CONF).exists(): config()
    if safe(UPDATER).exists() and 'ANTISCANNER_PY_EOF' not in UPDATER.read_text():
        raise RuntimeError('Не подтверждён установленный обновлятор; сначала обновите установку')
    for path in (CONF_DIR,): purge_tree(path,remove=False)
    unit_files=[]; expected=unit_texts()
    for u in UNITS:
        p=safe(UNIT/u)
        fragment=run('systemctl','show','-p','FragmentPath','--value',u).stdout.strip()
        dropins=run('systemctl','show','-p','DropInPaths','--value',u).stdout.strip()
        if dropins or (fragment and fragment!=str(p)):
            raise RuntimeError(f'Чужая конфигурация службы {u}')
        if p.exists():
            if p.read_text()!=expected[u]: raise RuntimeError(f'Изменённый файл службы {u}')
            unit_files.append(p)
    local_files=[UPDATER,CONF,CURRENT,LEGACY,ROTATE,STATE/'last-attempt']+unit_files
    changes={}
    for v in (4,6):
        for p,is_ufw in ((Path('/etc/ufw/before.rules' if v==4 else '/etc/ufw/before6.rules'),True),(Path(f'/etc/iptables/rules.v{v}'),False)):
            if safe(p).exists():
                text=p.read_text()
                edited=edit_file(text,v,ufw=True) if is_ufw else edit_file(text,v)
                if edited!=text:
                    run('iptables-restore' if v==4 else 'ip6tables-restore','-w','10','--test',*(('--noflush',) if is_ufw else ()),data=edited)
                    changes[p]=edited
    # В сторонних сохранённых файлах ссылки должны быть разобраны вручную.
    for p in (Path('/etc/iptables/ipsets'),Path('/etc/ufw/user.rules'),Path('/etc/ufw/user6.rules'),Path('/etc/ufw/after.rules'),Path('/etc/ufw/after6.rules')):
        if safe(p).exists():
            for line in p.read_text().splitlines():
                if not line.lstrip().startswith('#') and any(re.search(r'(?<![\w-])'+re.escape(x)+r'(?![\w-])',line) for x in (*SETS.values(),'SCANNERS-BLOCK',TCP_CHAIN)):
                    raise RuntimeError(f'Сторонняя сохранённая ссылка: {p}')
    oldcron=cron_read()
    cron_lines=cron_new(oldcron).splitlines()[:-1]
    newcron='\n'.join(cron_lines)+ ('\n' if cron_lines else '')
    oldrules=snapshot_rules()
    empty={v:({}, {}) for v in (4,6)}
    live_sets()  # Проверка типов и содержимого собственных наборов.
    existing=names()
    saved_sets={n:run('ipset','save',n).stdout for n in SETS.values() if n in existing}
    snapshots={}
    for p in set(local_files)|set(changes):
        if safe(p).exists(): snapshots[p]=(p.read_bytes(),stat.S_IMODE(p.stat().st_mode))
    oldenabled={p.name:enabled(p.name) for p in unit_files}
    oldactive={p.name:active(p.name) for p in unit_files}
    print('Удаляются собственные правила, наборы, службы, cron и конфигурация. Общий firewall сохраняется. Собственные журналы, состояние и все резервные копии будут удалены.')
    if input('Подтвердите удаление [y/N]: ').strip().lower()!='y':
        log('INFO','Удаление отменено'); return
    ensure_dir(CONF_DIR/'backup')
    backup=Path(tempfile.mkdtemp(prefix='uninstall.',dir=CONF_DIR/'backup'))
    for p,(data,mode) in snapshots.items(): atomic(backup/str(p).replace('/','_'),data,0o600)
    atomic(backup/'crontab',oldcron or '')
    atomic(backup/'ipset.save',''.join(saved_sets.values()))
    for v in (4,6): atomic(backup/f'iptables-v{v}.save',run('iptables-save' if v==4 else 'ip6tables-save').stdout)
    changed=[]; removed_sets=[]; cron_changed=False; touched_units=False; rules_changed=False
    try:
        if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
        for p,(data,mode) in snapshots.items():
            if safe(p).read_bytes()!=data: raise RuntimeError(f'Файл изменился параллельно: {p}')
        touched_units=True
        for p in sorted(unit_files,key=lambda p:not p.name.endswith('.timer')):
            run('systemctl','stop',p.name)
            run('systemctl','disable',p.name)
        if cron_read()!=oldcron: raise RuntimeError('Crontab изменился параллельно')
        if newcron!=(oldcron or ''):
            cron_changed=True; run('crontab','-',data=newcron)
            if (cron_read() or '')!=newcron: raise RuntimeError('Расписание не подтверждено')
        for p,text in changes.items():
            if safe(p).read_bytes()!=snapshots[p][0]: raise RuntimeError(f'Файл изменился параллельно: {p}')
            changed.append(p); atomic(p,text,snapshots[p][1])
        rules_changed=True; restore_rules(empty)
        if snapshot_rules()!=empty: raise RuntimeError('Удаление правил не подтверждено')
        for name in saved_sets:
            result=run('ipset','list','-t',name).stdout
            if not re.search(r'^References:\s*0\s*$',result,re.M): raise RuntimeError(f'Сторонняя ссылка на ipset {name}')
        for name in saved_sets:
            run('ipset','destroy',name); removed_sets.append(name)
        for p in local_files:
            if p in snapshots:
                if safe(p).read_bytes()!=snapshots[p][0]: raise RuntimeError(f'Файл изменился параллельно: {p}')
                changed.append(p); p.unlink()
        run('systemctl','daemon-reload')
        if any(active(u) or enabled(u) for u in UNITS): raise RuntimeError('Остались активные службы')
        if set(SETS.values()) & names(): raise RuntimeError('Остались наборы ipset')
    except BaseException:
        errors=[]
        def attempt(f):
            try: f()
            except Exception as e: errors.append(str(e))
        for name in removed_sets: attempt(lambda name=name:run('ipset','restore',data=saved_sets[name]))
        for p in reversed(changed):
            attempt(lambda p=p:atomic(p,*snapshots[p]))
        if rules_changed: attempt(lambda:restore_rules(oldrules))
        if cron_changed:
            if (cron_read() or '')==newcron: attempt(lambda:run('crontab','-',data=oldcron or ''))
            else: errors.append('Crontab изменён параллельно; копия сохранена')
        if touched_units:
            attempt(lambda:run('systemctl','daemon-reload'))
            for u in oldenabled:
                if oldenabled[u]: attempt(lambda u=u:run('systemctl','enable',u))
                if oldactive[u]: attempt(lambda u=u:run('systemctl','start','--no-block',u))
        if errors: log('ERROR','Неполный откат: '+'; '.join(errors))
        log('INFO',f'Резервная копия: {backup}')
        raise
    purge_artifacts()
    log('SUCCESS','AntiScanner удалён вместе с собственными данными и копиями')


def main():
    if os.geteuid()!=0: raise RuntimeError('Запустите от имени root')
    os.umask(0o077)
    cmd=sys.argv[1] if len(sys.argv)>1 else 'update'
    if cmd not in ('install','--uninstall','restore','update','update-log','ensure-rules','tcpflags') or len(sys.argv)>2: raise ValueError('Использование: update-antiscanner.sh [update|update-log|restore|ensure-rules|tcpflags]')
    if cmd=='update-log': redirect_log(); cmd='update'
    with lock(120):
        if cmd=='--uninstall':
            if __file__=='<stdin>': raise RuntimeError('Для удаления запустите установщик с --uninstall')
            uninstall_self(); return
        ensure_dir(CONF_DIR)
        if cmd=='install':
            if __file__=='<stdin>': raise RuntimeError('Используйте установщик')
            if not Path('/run/systemd/system').is_dir(): raise RuntimeError('Требуется работающий systemd')
            source="#!/bin/bash\nexec /usr/bin/python3 - \"$@\" <<'ANTISCANNER_PY_EOF'\n"+Path(__file__).read_text()+"\nANTISCANNER_PY_EOF\n"
            install_self(source); return
        cfg=config()
        if cmd=='restore': restore(cfg)
        elif cmd in ('ensure-rules','tcpflags'): heal(cfg)
        else: refresh(cfg)


if __name__=='__main__':
    def interrupted(signum,frame): raise KeyboardInterrupt(f'Сигнал {signum}')
    signal.signal(signal.SIGTERM,interrupted)
    try: main()
    except (Exception,KeyboardInterrupt) as e:
        log('ERROR',str(e) or type(e).__name__); sys.exit(1)

ANTISCANNER_INSTALL_PY
# Экран установки (не используется плановым обновлятором).
if [[ -t 1 && ${TERM:-dumb} != dumb && -z ${NO_COLOR+x} ]]; then
    printf '\033[1;36m%s\n%s\033[0m\n%s\n\033[1;36m%s\033[0m\n\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'AntiScanner' 'Защита входящего трафика IPv4/IPv6' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━'
else
    printf '%s\n' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' 'AntiScanner' 'Защита входящего трафика IPv4/IPv6' '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━' ''
fi
/usr/bin/python3 "$work/core.py" "${1:-install}"
