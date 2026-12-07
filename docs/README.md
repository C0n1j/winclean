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
  <a href="https://www.ko-fi.com/c0nij" title="Ko-fi">
    <img src="https://img.shields.io/badge/Ko--fi-Inv%C3%ADtame%20a%20un%20caf%C3%A9-FF5E5B?style=for-the-badge&logo=ko-fi&logoColor=white&labelColor=0F172A" alt="Invítame a un café en Ko-fi">
  </a>
</p>
