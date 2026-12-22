# Eyes Cerberus Fleet

[По-русски](#ru) · [Install Eyes Cerberus](../README.md#install-on-a-linux-host)

**A server can keep sending reports after its scanner stops completing checks.** Fleet tracks two times for each host. When did the collector receive a report? When did the scanner last finish a pass?

Fleet is a separate private pilot. These screenshots use fictional hosts and the Russian interface. Installing the public 3.1 package starts no Fleet connection and requires no Fleet account.

## Two problems at 14:03 UTC

In this example each sender reports once a minute. The collector flags three missed intervals or a scan at least three minutes old.

| Host | Latest report | Last completed scan | First check |
|---|---|---|---|
| shop-01 | 14:00 | 14:00 | Check the sender, the host and the network path. Silence alone cannot tell you which failed. |
| worker-02 | 14:03 | 14:00 | Run `sudo cerberus doctor` on this host. The sender is still working. |
| edge-03 | 14:03 | 14:03 | Monitoring is current. Review any open observations separately with `sudo cerberus open`. |

![Three example servers, one missing report and one overdue scan](fleet-two-failures.png)

## A minute later

At 14:04, shop-01 reports a fresh pass. All three senders are back, but worker-02 still reports the 14:00 scan. Its warning remains until a newer pass arrives.

![The shop has recovered while the worker still reports an old scan](fleet-recovery.png)

The pilot sends a signed summary with a host alias, timestamps, version, settings, SSH monitoring status and an observation count. Raw logs, peer addresses, key contents and process commands stay on the host. A collector on the same VPS goes down with it. Detecting a complete outage requires an independent observer.

<a id="ru"></a>

## Как отличить потерю связи от остановки сканера

Fleet — отдельный закрытый пилот. В публичной версии 3.1 нет обязательной регистрации или отправки отчётов в Fleet. На снимках выше показаны вымышленные серверы.

В этом примере отчёт ожидается раз в минуту. На первом снимке в 14:03 UTC у двух узлов последняя завершённая проверка была в 14:00. Дальнейшие действия зависят от того, когда пришёл отчёт.

- **shop-01** пропустил три отчёта. Проверьте отправитель, доступность VPS и сеть. Сам по себе пропуск отчётов не указывает на причину.
- **worker-02** прислал отчёт в 14:03 со старым временем прохода. Проверьте сканер на самом узле командой `sudo cerberus doctor`.
- **edge-03** прислал свежие данные о завершённой проверке. Для разбора открытых наблюдений используйте `sudo cerberus open`.

На втором снимке в 14:04 связь есть со всеми тремя узлами. Для worker-02 остаётся предупреждение, пока сканер не подтвердит новый проход.

В сводке передаются псевдоним узла, отметки времени, версия, параметры проверки, статус наблюдения за SSH и число открытых сигналов. Содержимое журналов, адреса участников SSH, ключи и команды процессов остаются на узле. При размещении на одном VPS сборщик отключится вместе с ним. Для оповещения о полном отказе нужна независимая машина.

[Установка и команды Eyes Cerberus](../README.ru.md)
