# Debian 13 with 0.3.55 does not start: recovery

[English](#english) · [Русский](#русский) · [Español](#español)

The machine still works and has not been restarted: [steps before a restart](#before-restart-en) · [шаги до перезагрузки](#before-restart-ru) · [pasos antes de reiniciar](#before-restart-es)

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

This puts back the start image that Debian had before Frivane. The early start protection is then off: until the VPN is up, traffic can leave outside the tunnel. Before any kernel update or another restart, run the [steps below](#before-restart-en).

We confirmed this on a test machine where the VPN itself was not set up. The same steps also brought back a machine where the new kernel had been removed with `apt remove`. On such a machine 0.3.55 then refuses to remove its boot protection, so do not update its kernel until a fixed version is out.

<a id="before-restart-en"></a>

### Debian 13 with 0.3.55: make the next restart safe

Is this machine affected? If this command shows a file name, yes. If it says "No such file or directory", there is nothing to do:

```sh
ls /etc/kernel/postinst.d/00-aegis-initrd-space
```

Paste this whole block. It works before a kernel update and also after one, as long as the machine has not been restarted yet. It also suits a machine that you already recovered with the steps on this page. It downloads nothing. If it stops or the power goes off, paste it again.

```sh
sudo bash <<'END'
set -eu
b=/var/lib/aegis-install/boot-backup; k=$(uname -r); i=/boot/initrd.img-$k; r=/var/lib/frivane-kernel-hold
[ -e /etc/kernel/postinst.d/00-aegis-initrd-space ] || { echo "NOTHING TO DO: this machine has no start protection of Frivane"; exit 0; }
[ -s "$b/$k.initrd" ] || { echo "STOPPED, nothing was changed: no saved start image for $k"; exit 1; }
cp "$b/$k.initrd" "$i.new"; sync; mv "$i.new" "$i"; sync
export DEBIAN_FRONTEND=noninteractive
l() { dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'linux-image-*' | grep "^.$1" | tr -s ' ' | cut -d' ' -f2 | grep -vx "linux-image-$k" || true; }
n=$(l '[UFHWt]'); [ -z "$n" ] || apt-get remove -y $n
for p in "linux-image-$k" $(l i); do
  apt-mark showhold | grep -qx "$p" || { echo "$p" >> "$r"; sync; apt-mark hold "$p"; }
done; sync
echo "DONE: a restart is safe. The kernel stays as it is until the next Frivane version."
END
```

The last line must begin with `DONE`. If it does not, do not restart, and send us the output.

What to expect:

- The VPN, the internet and your SSH session keep working. In our test one check per second missed one of twelve.
- The early start protection of Frivane is off until the next version. The network rules of the VPN still load before the network card: in our test about 1 second before it (5.2 s and 6.2 s after the start). In that start no packet went to the internet outside the VPN; only local traffic did (DHCP, ARP, IPv6 neighbour messages) and answers to incoming SSH. We measured this on one test machine with systemd-networkd; another machine may behave differently.
- The kernel stays as it is. Security updates of the kernel do not arrive until you lift the hold. Other packages update as usual.

Do not lift the hold while 0.3.55 is installed. After the next version of Frivane is installed, its notes will say when to run:

```sh
sudo apt-mark unhold $(cat /var/lib/frivane-kernel-hold)
sudo apt update && sudo apt install linux-image-cloud-amd64
```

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

Так возвращается образ запуска, который был у Debian до Frivane. Ранняя защита при запуске после этого выключена: пока VPN не поднялся, трафик может идти мимо туннеля. До обновления ядра и до следующей перезагрузки выполните [шаги ниже](#before-restart-ru).

Мы проверили это на тестовой машине, где сам VPN не был настроен. Те же шаги вернули и машину, с которой новое ядро удалили через `apt remove`. На такой машине 0.3.55 потом отказывается снимать защиту запуска, поэтому не обновляйте на ней ядро до выхода исправленной версии.

<a id="before-restart-ru"></a>

### Debian 13 с 0.3.55: как безопасно перезагрузиться

Касается ли это вашей машины? Если команда показала имя файла, да. Если она ответила «No such file or directory», делать ничего не нужно:

```sh
ls /etc/kernel/postinst.d/00-aegis-initrd-space
```

Вставьте весь блок целиком. Он подходит и до обновления ядра, и после него, пока машину ещё не перезагружали. Подходит и машине, которую вы уже вернули шагами с этой страницы. Он ничего не скачивает. Если он остановился или пропало питание, вставьте его ещё раз.

```sh
sudo bash <<'END'
set -eu
b=/var/lib/aegis-install/boot-backup; k=$(uname -r); i=/boot/initrd.img-$k; r=/var/lib/frivane-kernel-hold
[ -e /etc/kernel/postinst.d/00-aegis-initrd-space ] || { echo "NOTHING TO DO: this machine has no start protection of Frivane"; exit 0; }
[ -s "$b/$k.initrd" ] || { echo "STOPPED, nothing was changed: no saved start image for $k"; exit 1; }
cp "$b/$k.initrd" "$i.new"; sync; mv "$i.new" "$i"; sync
export DEBIAN_FRONTEND=noninteractive
l() { dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'linux-image-*' | grep "^.$1" | tr -s ' ' | cut -d' ' -f2 | grep -vx "linux-image-$k" || true; }
n=$(l '[UFHWt]'); [ -z "$n" ] || apt-get remove -y $n
for p in "linux-image-$k" $(l i); do
  apt-mark showhold | grep -qx "$p" || { echo "$p" >> "$r"; sync; apt-mark hold "$p"; }
done; sync
echo "DONE: a restart is safe. The kernel stays as it is until the next Frivane version."
END
```

Последняя строка должна начинаться с `DONE`. Если это не так, не перезагружайтесь и пришлите нам вывод.

Чего ждать:

- VPN, интернет и ваш сеанс SSH продолжают работать. В нашей проверке раз в секунду не прошёл один запрос из двенадцати.
- Ранняя защита Frivane при запуске выключена до следующей версии. Сетевые правила VPN по-прежнему загружаются раньше сетевой карты: в нашей проверке примерно за 1 секунду до неё (5,2 с и 6,2 с от запуска). При этом запуске в интернет мимо VPN не ушло ни одного пакета; были только местные служебные пакеты (DHCP, ARP, соседи IPv6) и ответы на входящий SSH. Мы измерили это на одной тестовой машине с systemd-networkd; на другой может быть иначе.
- Ядро остаётся прежним. Обновления безопасности ядра не приходят, пока вы не снимете придержку. Остальные пакеты обновляются как обычно.

Не снимайте придержку, пока стоит 0.3.55. Когда поставите следующую версию Frivane, в её описании будет сказано, когда выполнить:

```sh
sudo apt-mark unhold $(cat /var/lib/frivane-kernel-hold)
sudo apt update && sudo apt install linux-image-cloud-amd64
```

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

Así vuelve la imagen de arranque que Debian tenía antes de Frivane. La protección temprana queda desactivada: hasta que la VPN esté activa, el tráfico puede salir fuera del túnel. Antes de actualizar el kernel o de reiniciar otra vez, sigue los [pasos de abajo](#before-restart-es).

Lo confirmamos en una máquina de prueba en la que la VPN no estaba configurada. Los mismos pasos también recuperaron una máquina en la que se había eliminado el kernel nuevo con `apt remove`. En una máquina así la 0.3.55 se niega después a quitar su protección de arranque, así que no actualices su kernel hasta que salga una versión corregida.

<a id="before-restart-es"></a>

### Debian 13 con 0.3.55: cómo reiniciar sin riesgo

¿Afecta a tu máquina? Si este comando muestra un nombre de archivo, sí. Si responde "No such file or directory", no hay nada que hacer:

```sh
ls /etc/kernel/postinst.d/00-aegis-initrd-space
```

Pega el bloque entero. Sirve antes de una actualización del kernel y también después, mientras no hayas reiniciado la máquina. También sirve para una máquina que ya recuperaste con los pasos de esta página. No descarga nada. Si se detiene o se corta la luz, pégalo otra vez.

```sh
sudo bash <<'END'
set -eu
b=/var/lib/aegis-install/boot-backup; k=$(uname -r); i=/boot/initrd.img-$k; r=/var/lib/frivane-kernel-hold
[ -e /etc/kernel/postinst.d/00-aegis-initrd-space ] || { echo "NOTHING TO DO: this machine has no start protection of Frivane"; exit 0; }
[ -s "$b/$k.initrd" ] || { echo "STOPPED, nothing was changed: no saved start image for $k"; exit 1; }
cp "$b/$k.initrd" "$i.new"; sync; mv "$i.new" "$i"; sync
export DEBIAN_FRONTEND=noninteractive
l() { dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' 'linux-image-*' | grep "^.$1" | tr -s ' ' | cut -d' ' -f2 | grep -vx "linux-image-$k" || true; }
n=$(l '[UFHWt]'); [ -z "$n" ] || apt-get remove -y $n
for p in "linux-image-$k" $(l i); do
  apt-mark showhold | grep -qx "$p" || { echo "$p" >> "$r"; sync; apt-mark hold "$p"; }
done; sync
echo "DONE: a restart is safe. The kernel stays as it is until the next Frivane version."
END
```

La última línea debe empezar por `DONE`. Si no es así, no reinicies y envíanos la salida.

Qué esperar:

- La VPN, internet y tu sesión SSH siguen funcionando. En nuestra prueba, con una comprobación por segundo, falló una de doce.
- La protección temprana de Frivane al arrancar queda desactivada hasta la próxima versión. Las reglas de red de la VPN se siguen cargando antes que la tarjeta de red: en nuestra prueba, alrededor de 1 segundo antes (5,2 s y 6,2 s desde el arranque). En ese arranque no salió ningún paquete a internet fuera de la VPN; solo hubo tráfico local (DHCP, ARP, vecinos IPv6) y respuestas a SSH entrante. Lo medimos en una máquina de prueba con systemd-networkd; en otra puede ser distinto.
- El kernel se queda como está. Las actualizaciones de seguridad del kernel no llegan hasta que quites la retención. Los demás paquetes se actualizan como siempre.

No quites la retención mientras tengas la 0.3.55. Cuando instales la próxima versión de Frivane, sus notas dirán cuándo ejecutar:

```sh
sudo apt-mark unhold $(cat /var/lib/frivane-kernel-hold)
sudo apt update && sudo apt install linux-image-cloud-amd64
```
