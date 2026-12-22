# AntiScanner

## Описание

Фильтрация известных сетевых сканеров через ipset и защита от аномальных TCP-флагов. Список обновляется ежедневно в 03:20, правила защиты проверяются каждые 2 минуты.

Поддерживаемые системы: Debian/Ubuntu; root, systemd, Python 3, cron.

## Установка

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/AntiScanner/main/AntiScanner.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s")'
```

## Настройка

- **Файрвол:** UFW или iptables (FILTER).
- **TCP-защита:** `off` — только IP-список; `standard` — аномальные TCP-флаги; `strict` — дополнительно NEW без SYN.
- **Обновление при загрузке:** включить или отключить при первой установке.

## Удаление

```bash
sudo bash -c 's=$(curl -fsSL https://raw.githubusercontent.com/sngvy/AntiScanner/main/AntiScanner.sh) && [[ -n $s ]] && bash <(printf "%s\n" "$s") --uninstall'
```

Удаляются собственные правила, ipset, службы, расписание, конфигурация, журналы и резервные копии. Установленные пакеты и сторонние правила файрвола сохраняются.

## Файлы и службы

| Путь | Назначение |
|---|---|
| `/etc/antiscanner/` | Конфигурация и списки адресов |
| `/etc/antiscanner/backup/` | Временные резервные копии для отката при ошибках |
| `/etc/logrotate.d/antiscanner` | Ротация журнала |
| `/usr/local/bin/update-antiscanner.sh` | Обновление списков и управление правилами |
| `/var/log/antiscanner_update.log` | Журнал обновлений |

| Служба | Назначение |
|---|---|
| `antiscanner-ipset.service` | Восстановление ipset при загрузке |
| `antiscanner-rules.service` | Проверка и восстановление правил |
| `antiscanner-rules.timer` | Проверка каждые 2 минуты |
| `antiscanner-update.service` | Обновление при загрузке (опционально) |
| `cron` | Ежедневное обновление списка |

## Диагностика

```bash
# Состояние таймера
systemctl status antiscanner-rules.timer

# Список ipset
sudo ipset list -n

# Расписание обновлений
sudo crontab -l

# Журнал обновлений
sudo tail -n 50 /var/log/antiscanner_update.log
```

Ручное обслуживание:

```bash
# Обновление списка
sudo /usr/local/bin/update-antiscanner.sh update

# Проверка и восстановление правил
sudo /usr/local/bin/update-antiscanner.sh ensure-rules
```
