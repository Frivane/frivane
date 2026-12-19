# Frivane para Linux y OpenWrt

**Actualizar el escritorio Linux desde 0.3.54**

Cuando se publique la versión 0.3.55, vuelve a ejecutar el mismo comando de instalación.

```sh
curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash
```

Si el dispositivo ya está registrado, verás `Updated to 0.3.55`. No necesitas otra invitación.
Si descargaste los paquetes, guarda en una carpeta vacía solo los paquetes de cliente
y escritorio 0.3.55 de tu distribución y arquitectura. Desde esa carpeta, ejecuta
`sudo apt install ./frivane-client*.deb ./frivane-desktop*.deb` en Ubuntu o Debian,
o `sudo dnf install ./frivane-*.rpm` en AlmaLinux.
Deja instalados los paquetes anteriores y conserva `/etc/aegis` y `/var/lib/aegis`.

| En 0.3.54 | Desde 0.3.55 |
| --- | --- |
| `aegis` | `frivane` |
| `aegis-client` | `frivane-client` |
| `aegis-server` | `frivane-server` |
| `aegis-desktop` | `frivane-desktop` |
| `luci-app-aegis` | `luci-app-frivane` |

Para consultar la versión, ejecuta `frivane-client --version`. La unidad de Linux sigue siendo `aegis-client.service`.
En el router, consulta la [guía de OpenWrt](../../platforms/openwrt/install.es.md) antes de actualizar con la protección activa.
