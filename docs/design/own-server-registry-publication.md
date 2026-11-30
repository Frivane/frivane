# OS-07: доверенный писатель и read-only публикация реестра

Статус: предложение контракта и минимальные исходники для согласования с
hardening. Не перевод служб на новый UID, не native acceptance и не OS-07 GO.

## Единственный писатель

Один выделенный non-root UID службы выдачи владеет всем изменяемым registry
namespace, writer-lock, private pending/issuance/cancellation/history/receipts.
Refresh, invitation, issue/renew, revoke/name и exact recovery идут через этого
писателя, не от второго UID и не через group-writable registry. Relay только
читает и держит shared lock на read-only descriptor. Root owner control plane
может читать pinned writer files, но не становится вторым писателем: mutation
нужно делегировать issuer через утверждённый локальный control plane или fixed
CLI с безопасным переходом UID. Transport/custody этого делегирования — отдельная
проводка hardening; этот срез не добавляет непроверенный root→UID executor.

Новый opt-in namespace: `/var/lib/aegis-own-registry/registry.json`. Его parent
принадлежит writer UID, reader GID, mode02750. Setgid наследует reader GID для
новых staged files; писателю не нужны CAP_CHOWN/DAC override. Предки — root-owned,
без group/other write; root metadata `state.json` остаётся в прежнем root-owned
каталоге, не передаётся writer UID. Reader group — primary effective GID relay;
одного наличия чужой supplementary group недостаточно.

## Root pin, а не доверие произвольному владельцу 0640

`/etc/aegis-own/registry-publication.json`: root-owned regular nlink1,
mode0600/0640/0644, bounded4096, без symlinks/aliased ancestry и writable ancestors.
Пример (числа выделяет установщик аккаунтов, не копировать как реальные UID):

```json
{"schema":"aegis.own-server.registry-publication.v1","registry":"/var/lib/aegis-own-registry/registry.json","writer_uid":1001,"reader_gid":2001}
```

UID/GID ненулевые. Descriptor не хранится рядом в writer-owned каталоге, не
читается из env, не создаётся writer'ом и не даёт права сменить namespace. Смена
pin/UID — явная остановленная миграция root с readback, не live trust discovery.

| Артефакт | Владелец/режим | Кто читает/меняет |
| --- | --- | --- |
| registry.json, .floor, .lock | writer:reader0640 | Writer и relay/root читают; изменяет только writer |
| .pending, cancellation intent | writer:reader0600 | Writer/root читают; relay не получает contents |
| issuance journal/receipts/history | writer-private0600 | Проводка issuer custody остаётся отдельной |
| parent | writer:reader02750 | Relay traverse/read, не rename/unlink/create |
| root descriptor, install state, package floor | root-owned | Не находятся в writer-owned namespace |

Неподписанный filesystem snapshot не становится доверенным от mode0640:
одновременно проверяются root pin, exact path/role, writer UID, reader GID,
parent/ancestors, mode, nlink1, regular/bounds. Не совпало — fail closed.
Для остальных путей прежняя root/private policy остаётся без изменений.
Writer остаётся доверенной authority: его компрометация/откат сразу всех его
файлов не защищается этим контрактом. Он уже владеет issuance/CA trust; изоляция
ограничивает системные права и не позволяет скомпрометированному relay стать
писателем, а не обещает hardware anti-rollback против самого issuer.

## Сохранить протокол публикации и fail-closed

Snapshot/floor/lock не копируются в независимый «публичный» namespace: иначе
возник бы второй журнал и stale authorization при сбое публикации. Тот же один
writer держит прежний exclusive lock на journal→pending→floor→snapshot→receipt;
relay получает только shared read-only lock того же inode. Floor/hash/generation,
barriers, revocation tombstones, watcher staleness/TTL и replay правила прежние.
Relay может stat private barriers через directory search, но не читать их.
Read-only FD не является запретом kernel flock(EX) на Unix: злонамеренный
reader может удерживать shared/exclusive lock и вызвать DoS. Контракт запрещает
ему writer API/O_RDWR/изменение данных, не обещает невозможность такого DoS.
Stuck exclusive publication закрывает stale leases; shared-lock starvation
может сорвать revoke до commit, поэтому нельзя вернуть успешный revoke ACK.
Ни один такой lock не продлевает опубликованный policy TTL.

Точный euid у writer-lock **сохраняется**: после root-controlled передачи
владения writer UID и писатель, и lock имеют тот же UID. Mode0640 допустим у
такого lock только под новым root pin. Root/readers не могут вызывать writer
transaction и не должны создавать root-owned lock при ошибке маршрутизации.
Cancellation остаётся exact writer-owned0600; root read-only observation можно
разрешить только по тому же pin, не по «любому чужому файлу».

## Минимальная реализация и оставшаяся проводка

Исходники в `registry_publication.rs`: ограниченный role/custody reader и guards
для открытий/новых публикаций/lock под fixed opt-in namespace. Pure UID/GID/mode
модель проверяется без root/chown/смены пользователя; её тесты не заменяют
installed cross-UID checks. Legacy paths и generic secret readers не ослабляются.

Новая policy не включается сама: здесь не создаётся descriptor, не chown'ятся
реальные файлы, не меняются службы, их users/groups/config/registry path. Перед
включением hardening должен согласовать root migration, регистрацию namespace,
все issuer receipt/CA/cancellation/history readers, owner mutation delegation,
root renewal/CA custody и remove/update/rollback inventory. Текущий root-local
rotation job для common root layout должен отказать на несовместимом UID/layout,
а не делать chmod или читать ключи через ослабленную generic policy.

Native matrix: реальные два non-root UID; reader не может writer transaction/
O_RDWR, rename/unlink, cancellation read или private key read; отдельно malicious
read-only flock не даёт false commit/ACK или обхода stale/TTL. Writer публикует
каждый replacement с0640 без capabilities; приватные файлы остаются0600;
неверный root pin/UID/GID/mode/symlink/hardlink/ancestor вызывает отказ;
parallel refresh/revoke/recovery и все crash cuts сохраняют floor/barrier/lease
границы. Обе службы переживают restart без root, отзыв закрывает live traffic
в прежний bounded срок. R10/notice/полный workspace Clippy — на assembled tree.
