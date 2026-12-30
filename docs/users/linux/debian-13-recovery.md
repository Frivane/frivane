# Debian 13 with 0.3.55 does not start: recovery

[English](#english) · [Русский](#русский) · [Español](#español)

## English

This page is for Debian 13 servers and virtual machines (x86_64 cloud kernel) with Frivane 0.3.55 and whole-device protection that no longer start after a kernel update. The console ends with `initrd_early_network_unverified`.

The boot menu does not open on standard Debian cloud images. Use the rescue system of your hosting provider, or any Linux live system:

1. Start the rescue system. Find the system partition with `lsblk -f` (ext4, usually `/dev/vda1` or `/dev/sda1`).
2. As root, with your partition in the first line:

```sh
mount /dev/vda1 /mnt
for f in /mnt/var/lib/aegis-install/boot-backup/*.initrd; do cp "$f" "/mnt/boot/initrd.img-$(basename "$f" .initrd)"; done
umount /mnt
```

   If any line prints an error, stop and check the partition name.
3. Leave the rescue system and start the machine normally.

This puts back the start image that Debian had before Frivane. The early start protection is then off: until the VPN is up, traffic can leave outside the tunnel. Do not install kernel updates yet; the next step will be added here.

We confirmed this on a test machine where the VPN itself was not set up. The same steps also brought back a machine where the new kernel had been removed with `apt remove`. On such a machine 0.3.55 then refuses to remove its boot protection, so do not update its kernel until a fixed version is out.

## Русский

Эта страница для серверов и виртуальных машин с Debian 13 (облачное ядро x86_64), где стоит Frivane 0.3.55 с защитой всего устройства и которые перестали запускаться после обновления ядра. Консоль останавливается на `initrd_early_network_unverified`.

В обычных облачных образах Debian меню загрузки не открывается. Нужен режим восстановления (rescue) у хостинга или любой Linux с флешки:

1. Запустите систему восстановления. Найдите системный раздел командой `lsblk -f` (ext4, обычно `/dev/vda1` или `/dev/sda1`).
2. От root, подставив свой раздел в первую строку:

```sh
mount /dev/vda1 /mnt
for f in /mnt/var/lib/aegis-install/boot-backup/*.initrd; do cp "$f" "/mnt/boot/initrd.img-$(basename "$f" .initrd)"; done
umount /mnt
```

   Если какая-то строка вывела ошибку, остановитесь и проверьте имя раздела.
3. Выйдите из режима восстановления и запустите машину как обычно.

Так возвращается образ запуска, который был у Debian до Frivane. Ранняя защита при запуске после этого выключена: пока VPN не поднялся, трафик может идти мимо туннеля. Обновления ядра пока не ставьте, следующий шаг появится здесь.

Мы проверили это на тестовой машине, где сам VPN не был настроен. Те же шаги вернули и машину, с которой новое ядро удалили через `apt remove`. На такой машине 0.3.55 потом отказывается снимать защиту запуска, поэтому не обновляйте на ней ядро до выхода исправленной версии.

## Español

Esta página es para servidores y máquinas virtuales con Debian 13 (kernel cloud x86_64) y Frivane 0.3.55 con protección de todo el dispositivo que ya no arrancan tras una actualización del kernel. La consola se detiene en `initrd_early_network_unverified`.

En las imágenes cloud habituales de Debian el menú de arranque no se abre. Usa el modo de rescate de tu proveedor o cualquier Linux en USB:

1. Inicia el sistema de rescate. Busca la partición del sistema con `lsblk -f` (ext4, normalmente `/dev/vda1` o `/dev/sda1`).
2. Como root, con tu partición en la primera línea:

```sh
mount /dev/vda1 /mnt
for f in /mnt/var/lib/aegis-install/boot-backup/*.initrd; do cp "$f" "/mnt/boot/initrd.img-$(basename "$f" .initrd)"; done
umount /mnt
```

   Si alguna línea muestra un error, detente y comprueba el nombre de la partición.
3. Sal del modo de rescate e inicia la máquina normalmente.

Así vuelve la imagen de arranque que Debian tenía antes de Frivane. La protección temprana queda desactivada: hasta que la VPN esté activa, el tráfico puede salir fuera del túnel. No instales todavía actualizaciones del kernel; el siguiente paso aparecerá aquí.

Lo confirmamos en una máquina de prueba en la que la VPN no estaba configurada. Los mismos pasos también recuperaron una máquina en la que se había eliminado el kernel nuevo con `apt remove`. En una máquina así la 0.3.55 se niega después a quitar su protección de arranque, así que no actualices su kernel hasta que salga una versión corregida.
