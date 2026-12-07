<a id="top"></a>

<div align="center">
  <img src="../assets/logo.svg" width="144" alt="Logotipo de winclean">
</div>

<h1 align="center">winclean</h1>

<p align="center"><strong>Analizador seguro de caché en disco para Windows, desinstalador limpio de aplicaciones y cuarentena reversible — desarrollado en Rust.</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.100%2B-EA580C?style=for-the-badge&logo=rust&logoColor=white&labelColor=0F172A" alt="Rust">
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0284C7?style=for-the-badge&logo=windows&logoColor=white&labelColor=0F172A" alt="Windows 10/11">
  <img src="https://img.shields.io/badge/UI-CLI%20%2B%20egui%20Desktop-38BDF8?style=for-the-badge&labelColor=0F172A" alt="CLI y escritorio egui">
  <img src="https://img.shields.io/badge/Locale-English%20%C2%B7%20Espa%C3%B1ol-22C55E?style=for-the-badge&labelColor=0F172A" alt="Bilingüe ES/EN">
  <img src="https://img.shields.io/badge/License-MIT-94A3B8?style=for-the-badge&labelColor=0F172A" alt="Licencia MIT">
</p>

<p align="center">
  <a href="../README.md">English</a>
  &nbsp;·&nbsp;
  <strong>Español</strong>
</p>

<p align="center">
  <strong>
    <a href="#instalacion">Instalación</a>
    &nbsp;·&nbsp;
    <a href="#inicio-rapido-cli">Inicio rápido CLI</a>
    &nbsp;·&nbsp;
    <a href="#aplicacion-de-escritorio">Aplicación de escritorio</a>
    &nbsp;·&nbsp;
    <a href="#garantias-de-seguridad">Seguridad</a>
    &nbsp;·&nbsp;
    <a href="#arquitectura">Arquitectura</a>
    &nbsp;·&nbsp;
    <a href="#personalizacion-de-reglas">Reglas personalizadas</a>
  </strong>
</p>

<br>

`winclean` resuelve dos problemas reales de almacenamiento en Windows sin poner en riesgo tu sistema:

1. **Limpieza de caché y archivos temporales**: Analiza carpetas temporales, actualizadores multiversión de Squirrel, cachés de shaders de GPU y cachés de paquetes de desarrollo (`Gradle`, `Maven`, `NuGet`, `Go`, `npm`, `pnpm`, `Unity`, `Playwright`, `Pub`) mediante reglas declarativas en TOML — sin seguir junctions NTFS ni hidratar archivos de OneDrive disponibles solo en la nube.
2. **Desinstalador limpio de aplicaciones + Cuarentena reversible**: Inventaria aplicaciones instaladas en `HKLM`, `WOW6432Node` y `HKCU`, resuelve destinos de junctions NTFS para informar el uso físico real en disco y la letra de unidad (`C:`, `D:`, `E:`), ejecuta desinstaladores oficiales, detecta restos con puntuación de confianza y los mueve a una cuarentena reversible (`D:\.winclean-quarantine`) con copias de seguridad automáticas en `.reg`.

---

<a id="instalacion"></a>

## Instalación

### Requisitos previos

- **Windows 10 / 11** (64 bits)
- **Toolchain de Rust** (`cargo` y `rustc` mediante [`rustup`](https://rustup.rs/), MSVC o `x86_64-pc-windows-gnullvm` con LLVM-MinGW)

### Compilar desde el código fuente

```powershell
git clone https://github.com/C0n1j/winclean.git
cd winclean
cargo build --release --workspace
```

Esto genera dos binarios independientes en `target\release\`:

| Binario | Propósito |
|---|---|
| `target\release\winclean.exe` | CLI de terminal (`scan`, `clean`, `apps`, `quarantine`) |
| `target\release\winclean-gui.exe` | Interfaz gráfica nativa de escritorio (sin ventana de consola) |

> **Consejo**: Copia ambos archivos `.exe` en una carpeta incluida en tu `PATH` (por ejemplo `D:\tools\winclean\`) para ejecutar `winclean` desde cualquier terminal o abrir `winclean-gui` desde el menú Inicio o el Escritorio.

<p align="right"><a href="#top">Volver arriba ↑</a></p>

---

<a id="inicio-rapido-cli"></a>

## Inicio rápido CLI

Todos los comandos destructivos de la CLI usan **`--dry-run`** por defecto, de modo que nada se modifica a menos que pases `--yes`.

### 1. Analizador y limpiador de caché

```powershell
# Analizar todas las reglas por defecto y mostrar el espacio local recuperable
winclean scan

# Previsualizar la limpieza sin eliminar nada (comportamiento por defecto)
winclean clean

# Ejecutar la limpieza para categorías específicas o todas las reglas listas
winclean clean --category temp,updaters --yes
winclean clean --yes
```

### 2. Aplicaciones instaladas y escáner de restos

```powershell
# Listar aplicaciones instaladas ordenadas por tamaño real en disco (resuelve junctions NTFS)
winclean apps list --limit 25

# Filtrar por letra de unidad física (ej. C: o E:) o por nombre
winclean apps list --drive C:
winclean apps list --drive E: --filter adobe

# Previsualizar desinstalador oficial + restos (dry-run)
winclean apps uninstall "HitPaw Video Enhancer"

# Ejecutar el desinstalador oficial y escanear restos posteriores a la desinstalación
winclean apps uninstall "HitPaw Video Enhancer" --yes
```

### 3. Cuarentena reversible

```powershell
# Previsualizar restos de alta confianza (agrega --include-medium para AppData/ProgramData/HKCU)
winclean apps clean-leftovers "HitPaw Video Enhancer"
winclean apps clean-leftovers "HitPaw Video Enhancer" --include-medium --yes

# Listar, restaurar o purgar permanentemente paquetes en cuarentena
winclean quarantine list
winclean quarantine restore <BUNDLE_ID>
winclean quarantine purge <BUNDLE_ID> --yes
```

<p align="right"><a href="#top">Volver arriba ↑</a></p>

---

<a id="aplicacion-de-escritorio"></a>

## Aplicación de escritorio (`winclean-gui`)

Ejecuta `winclean-gui.exe` (o `cargo run -p winclean-gui --release`) para abrir la interfaz nativa en `egui` con cambio instantáneo **English / Español**:

- **Pestaña Cachés**: Analiza todas las reglas integradas, filtra por categoría, inspecciona aplicaciones con archivos bloqueados y abre **Revisar limpieza…** para confirmar las rutas exactas antes de eliminar.
- **Pestaña Aplicaciones**: Inventaria aplicaciones instaladas en todas las unidades, filtra por nombre/editor o unidad física (`C:`, `D:`, `E:`), visualiza reubicaciones con `NTFS Junction`, ejecuta desinstaladores oficiales y revisa restos `[HIGH]` / `[MEDIUM]` con casillas de verificación antes de moverlos a cuarentena.
- **Pestaña Cuarentena**: Inspecciona los paquetes en cuarentena en `D:\.winclean-quarantine`, restaura archivos y copias `.reg` con un clic, o purga permanentemente tras confirmación.

<p align="right"><a href="#top">Volver arriba ↑</a></p>

---

<a id="garantias-de-seguridad"></a>

## Garantías de seguridad

| Riesgo | Protección integrada |
|---|---|
| **Rutas críticas de Windows** | Rechazo estricto de raíces de unidad, `Windows\Installer`, `WinSxS`, `System32`, `SysWOW64`, `Program Files`, raíces de `AppData`, `WinGet\Packages` y recorrido `..` |
| **Binarios hermanos protegidos** | Protección bidireccional contra solapamiento que resguarda rutas configuradas (`go\bin`, `Unity\licenses`, `pnpm\global`) y rechaza borrados de carpetas ancestro |
| **Carpetas compartidas de fabricantes** | El escáner de restos de desinstalación bloquea raíces compartidas (`Microsoft`, `Adobe`, `Google`, `SteamLibrary`, `steamapps`, `Common Files`) para que quitar una app nunca afecte a aplicaciones hermanas |
| **Junctions NTFS (`mklink /J`)** | El escáner, el limpiador y la cuarentena inspeccionan `FILE_ATTRIBUTE_REPARSE_POINT` mediante `symlink_metadata` y nunca descienden ni eliminan a través de destinos enlazados |
| **OneDrive Archivos bajo demanda** | Omite marcadores `OFFLINE`, `RECALL_ON_OPEN` y `RECALL_ON_DATA_ACCESS` sin disparar descargas desde la nube |
| **Cachés de solo lectura (`go\pkg\mod`)** | Prioriza comandos nativos de cada herramienta (`go clean -modcache`, `npm.cmd`, `pnpm.cmd`, `dotnet`) y limpia atributos `READONLY` como respaldo |
| **Apps multiversión de Squirrel** | `keep = "newest"` compara segmentos numéricos semver (`3.10.0 > 3.7.1 > 3.10.0-beta.1`) para preservar la versión activa |
| **Copias de seguridad del Registro** | Los restos del Registro se exportan mediante `reg.exe export` y se verifica que no estén vacíos antes de ejecutar `reg.exe delete` |

<p align="right"><a href="#top">Volver arriba ↑</a></p>

---

<a id="arquitectura"></a>

## Arquitectura

`winclean` sigue una arquitectura hexagonal limpia en workspace para que todas las reglas de dominio, guardas de rutas y planificadores tengan pruebas unitarias sin tocar el sistema de archivos ni el Registro del equipo:

| Crate / Archivo | Responsabilidad |
|---|---|
| `crates/core` | Modelos de dominio puros (`rules`, `safety`, `planner`, `apps`, `quarantine`) sin syscalls del sistema operativo |
| `crates/platform-win` | Instantánea de procesos Win32 `ToolHelp`, `GetDiskFreeSpaceExW`, escáner paralelo `rayon` consciente de la nube, lector del Registro `Uninstall` y cuarentena `.reg` |
| `crates/cli` | CLI con `clap` (`scan`, `clean`, `apps`, `quarantine`) y pruebas end-to-end del binario |
| `crates/gui` | Aplicación de escritorio nativa con `eframe` / `egui` (pestañas `Caches`, `Apps`, `Quarantine`, bilingüe ES/EN) |
| `rules/default.toml` | Catálogo declarativo de reglas de caché embebido en tiempo de compilación (sobrescribible con `--rules <ARCHIVO>`) |

<p align="right"><a href="#top">Volver arriba ↑</a></p>

---

<a id="personalizacion-de-reglas"></a>

## Personalización de reglas

Pasa `--rules ruta\a\personalizado.toml` para probar o extender reglas de caché sin recompilar:

```toml
[[rule]]
id = "go-modcache"
name = "Go Module Cache"
category = "dev"
risk = "safe"
paths = ["%USERPROFILE%\\go\\pkg\\mod"]
protect = ["%USERPROFILE%\\go\\bin"]
command = { program = "go", args = ["clean", "-modcache"] }
mode = "delete-dir"
```

## Desarrollo y verificación

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

<p align="center">
  <sub>Desarrollado en Rust para Windows — seguro por defecto, reversible por diseño.</sub>
</p>

<p align="center">
  <a href="https://www.ko-fi.com/c0nij" title="Ko-fi" style="display: inline-flex; align-items: center; gap: 6px;">
    <span>Invítame a un café</span>
    <svg style="vertical-align: middle;" xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 640 640" fill="currentColor"><path d="M313.8 139C403.6 139 426.8 140.1 460.1 143.4C538.2 151.2 583.7 199.4 583.7 268.6L583.7 277.5C583.7 341.8 536.6 394.4 472.9 399.9C467.9 416.5 460.1 433.1 449.6 449.8C425.2 487.5 376.5 535.1 286.7 535.1L269 535.1C195.9 535.1 139.3 503.5 105.5 445.9C75.6 395.5 71.7 339.5 71.7 264.7C71.7 191 116.1 151.1 168.1 144.5C207.4 139.5 256.2 139 313.8 139zM313.8 180.6C253.4 180.6 210.2 181.1 177.5 186.1C131.5 192.8 113.2 218.8 113.2 265.3L113.4 291C114.6 348.3 120.5 388.1 140.9 425.5C167.5 474.8 215.7 493.7 270.6 493.7L287.8 493.7C359.8 493.7 394.8 458.8 414.1 428.3C423.5 412.8 431.8 395.6 436.3 374L439.6 360.2L459.5 360.2C503.8 360.2 542.1 324.2 542.1 278.2L542.1 269.9C542.1 218.4 509.9 191.2 454 184.6C422.4 181.8 403.6 180.7 313.8 180.7zM331 233.2C369.2 233.2 395.8 264.8 395.8 300.2C395.8 332.9 377.5 361.2 353.7 383.3C338.7 398.3 314.4 413.8 297.8 423.8C293.4 426.6 287.8 428.2 281.1 428.2C275.6 428.2 270.6 426.5 265.6 423.8C249 413.8 224.6 398.3 209.1 383.3C187.3 362.5 169.9 336.4 167.8 306.3L167.6 300.2C167.6 264.7 193.1 233.2 231.9 233.2C254.6 233.2 270.7 244.8 281.2 260.9C292.8 244.8 308.4 233.2 331.1 233.2zM453.5 229.3C481.8 229.3 497.3 245.9 497.3 272.5C497.3 299.1 481.8 315.2 453.5 315.2C444.6 315.2 439.7 310.2 439.7 303.5L439.7 240.9C439.7 234.2 444.7 229.3 453.5 229.3z"></path></svg>
  </a>
</p>
