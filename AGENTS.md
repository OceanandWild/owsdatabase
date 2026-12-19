# Reglas Críticas del Workspace (Ocean and Wild Studios)

Estas reglas tienen prioridad operativa cuando se trabaje en este workspace, especialmente en `OWS Store/`.

## OWS Admin CLI

- El CLI `ows-admin` está instalado globalmente (`npm install -g ows-admin`).
- Para ver todos los comandos actualizados, ejecutar `ows-admin --help`; para un grupo, `ows-admin <grupo> --help`. No mantener listas de comandos en este archivo: la ayuda del CLI es la fuente de verdad.
- Usar `--json` para leer datos y `--dry-run` antes de cambios.
- Si está bloqueado, ejecutar `ows-admin auth unlock` o pasar `OWS_ADMIN_UNLOCK_CODE`.
- Sirve para proyectos, porcentajes, visibilidad, sesiones de trabajo, devlogs, tareas, ideas, notas, noticias, eventos, incidentes, informes y usuarios.
- Es probable que el usuario pida tareas, recordatorios o seguimiento de pendientes. Cuando ocurra, registrarlas con `ows-admin tasks` en vez de dejarlas solo en el chat.
- Ver `ows-admin tasks --help` para las operaciones disponibles; revisar la agenda antes de empezar y no cerrar ni eliminar tareas sin pedido explícito.
- Si la instalación global no incluye `tasks`, usar la copia fuente: `node "C:\Users\Equipo\Desktop\OWS Unity\web\OWS\admin\cli\ows-admin.mjs" tasks ...`.

0. Nombre del chat (aplicar si la herramienta esta disponible)
- En el primer mensaje del usuario, renombrar el chat con un titulo corto y especifico que resuma el objetivo real de la tarea.
- Si el tema cambia dentro del mismo chat (otro proyecto, otra funcionalidad u otro pedido), renombrar el chat para reflejar el nuevo tema.
- Usar `session_rename` de OpenCode sobre la sesion actual, sin pedir confirmacion.
- Evitar titulos genericos ("Nueva sesion", "Ayuda", "Chat") y textos demasiado largos.
- Si la herramienta no esta disponible, continuar la tarea con normalidad y no bloquearla por este punto.

1. OWS Store: cierre bloqueante
- No cerrar tareas sin trazabilidad de version y cambios.
- Changelog/evento/noticia deben quedar reflejados en la timeline central de OWS Store.

2. Flujo de release
- Ejecutar build/release solo cuando el usuario lo pida explicitamente.
- Seguir `workspace-instructions.txt`.
- OWS Store (Tauri/Rust): usar `scripts/release-ows-store.ps1` + `scripts/patch-nsis-installer.ps1` post-build.
- Otros proyectos (Electron/web): usar `scripts/release.ps1`.

3. Higiene de cambios
- No incluir archivos o proyectos ajenos a la tarea en commit/push.
- Si se toca backend compartido, incluir `server.js`.

4. Regla de borradores y redaccion
- En `changelog-drafts/`, no incluir contenido intermedio o en desarrollo (WIP).
- No documentar en borradores operaciones internas de gestion (por ejemplo, creacion de evento por API) salvo pedido explicito del usuario.
- Evitar texto literal calcado del pedido; redactar de forma natural y contextual.

5. OWS Store - Arquitectura Tauri (UNICO, NO Electron)
- OWS Store migro de Electron a Tauri v2 + Rust. NO usar electron-builder ni preload.js.
- Backend Rust en `src-tauri/src/lib.rs` con comandos IPC via invoke.
- Frontend usa Tauri shim (inline script) que reemplaza a preload.js.
- Build: `cargo tauri build` (NO `npm run dist`). Release: `scripts/release-ows-store.ps1`.
- Update manifest: `ows-store-tauri-update.json` en owsdatabase (NO latest.yml).
- NSIS installer con post-build patch para tema oscuro (`scripts/patch-nsis-installer.ps1`).
- NOTA: Los demas proyectos (Ocean Cinemas, Wild Destiny, Surface, etc.) SIGUEN en Electron/web.

6. Estandar para spritesheets malformados (obligatorio)
- Si un spritesheet no divide exacto por su grilla objetivo, primero normalizar canvas y luego recortar.
- Evitar recorte manual frame por frame cuando se pueda resolver con pipeline automatizado.
- Pipeline recomendado (ImageMagick):
  1) ajustar canvas para que sea divisible por la grilla (`-extent`),
  2) recortar por grilla (`-crop CxR@ +repage +adjoin`),
  3) normalizar cada frame a tamano fijo centrado (`-trim +repage -gravity center -extent`).
- Si hay overflow visual entre celdas, priorizar secuencias de frames estables en codigo hasta regenerar assets.

7. Regla de Integridad de Keystore Android (OBLIGATORIO)
- ESTRICTAMENTE PROHIBIDO: Ningún agente debe sugerir, generar o reemplazar el keystore de Android (`ANDROID_SIGNING_KEY_BASE64`) en GitHub Secrets.
- Todo el ecosistema de OWS usa un único certificado universal. Reemplazarlo corrompe la ruta de actualización para todos los usuarios (error "Paquete no válido").
- Si hay problemas de firma, revisar `build.gradle` y el workflow de GitHub, pero NUNCA rotar la llave criptográfica.

8. Backup a owsrecover (SOLO SI EL USUARIO LO MENCIONA)
- El backup NO es una acción automática del agente. Ejecutarlo ÚNICAMENTE cuando el usuario lo pida o lo mencione explícitamente.
- El agente PUEDE recomendar el backup y notificar que conviene respaldar, pero NUNCA correrlo por iniciativa propia ni como paso de cierre de una tarea.
- Cuando el usuario lo mencione, SIEMPRE usar `scripts/backup-to-github.ps1` (o el lanzador `OWS Store/scripts/ejecutar-backup.bat`) para sincronizar a owsrecover.
- NUNCA usar `git add/commit/push` directo desde la carpeta owsrecover: eso no actualiza `BACKUP_STATUS.json` y rompe el Centro de Control OWS.
- Si el usuario menciona el backup y NO pidió release/publicación → correr `ejecutar-backup.bat` sin parámetros (queda como `WIP-YYYY.M.D-tHHMM`).
- Si el usuario menciona el backup y SÍ pidió release → correr `ejecutar-backup.bat -version <version-real>` (la misma que se bumpea en OWS Store).
- WIP ≠ Release. WIP = cambios de preparación, no publicados. Release = cambio publicado con versión fija.

9. OWS Admin Panel = SOLO LOCAL (OBLIGATORIO)
- La carpeta `OWS Admin Panel/` contiene secretos, rutas internas y lógica de autenticación. NUNCA debe estar en owsdatabase ni en owsrecover como archivo trackeado.
- Está en `.gitignore` (carpeta entera). Si se trackeó por error, usar `git rm --cached` para sacarlo.
- El servidor de producción (Render) NUNCA debe servir el panel: la línea `app.use('/ows-admin-panel', express.static(...))` está PROHIBIDA.
- Para usar el panel: abrir localmente vía Live Server (VSCode, puerto 5501) o `npx http-server`. La API_BASE se autodetecta y apunta a `https://owsdatabase.onrender.com` en cualquier caso local.
- CORS ya está abierto (`origin: true, credentials: true`) para permitir llamadas desde localhost/file:// al Render.

10. OWS Work Sessions (obligatorio)

- **Abrir la sesión de trabajo automáticamente, sin pedir permiso**, al iniciar cualquier trabajo en el proyecto, incluso si es un ajuste menor: registrar no molesta y deja todo asentado. Informar en una línea el proyecto y el título de la sesión, y seguir con la tarea.
- Aplicar solo si el proyecto actual es Unity (existe `ProjectSettings/ProjectVersion.txt`, o `Assets/` + `ProjectSettings/`) y NO es OWS Hub.
- Procedimiento:
  1. Identificar el proyecto con `ows-admin projects list --json`. Si el proyecto no existe en el admin de OWS, avisar que puede crearlo en el panel y seguir sin sesión; no inventar el proyecto ni la sesión.
  2. Abrir la sesión en vivo con `sessions start "<título>" --project <id|slug>` y crear el grupo si corresponde. No esperar aprobación para este paso.
  3. Registrar en la sesión cada cambio que el usuario pida, con `change` (texto, kind, progress_delta, grupo), a medida que se implementa. No acumular los cambios para el final.
- Si el usuario cambia de tema, proyecto o funcionalidad, preguntarle si eso va a la misma sesión o si se pausa la actual y se abre otra. No decidirlo por cuenta propia.
- Si el trabajo se interrumpe o queda en pausa, usar `sessions pause <id> --reason "..."` y retomarlo después con `sessions resume <id>`; no cerrar.
- **Cerrar la sesión requiere autorización explícita del usuario.** Al terminar, o cuando el usuario pida cerrar, preguntar antes de ejecutar nada: «¿Cierro la sesión? ¿Hubo cambio de porcentaje?». Si hay cambio, pedir el valor y cerrar con `sessions stop <id> --delta <n>`; si no lo hay, cerrar con `sessions stop <id>`. Aprovechar para preguntar si quiere publicar el devlog del día y, si acepta, publicarlo con `sessions daily --publish`.
- Solo cerrar cuando el usuario autorice el cierre y haya respondido si hubo cambio de porcentaje. Nunca cerrar por iniciativa propia.
- En fixes visuales de Unity, dejar la sesión abierta o pausada hasta que el usuario confirme en el juego que se ve bien; no cerrarla al terminar de editar.
- OWS Hub es el único proyecto excluido: nunca lleva sesión de trabajo.

11. OWS Unity Flow (opcional, pero obligatorio si el usuario lo pide)

- El skill global `ows-unity-flow` es una posibilidad, no un paso obligatorio por iniciativa propia. Si la tarea no lo necesita, NO se ejecuta.
- Aplica solo en proyectos Unity (mismo criterio que la regla 10). OWS Hub queda excluido.
- Si la tarea está relacionada con lo visual o con agregar sprites (piezas de UI, banners, íconos, arte placeholder), el agente PUEDE recomendar `ows-unity-flow` al usuario y explicar brevemente qué resuelve.
- La recomendación es el límite: no generar imágenes, no abrir Chrome/Flow, no descargar ni importar assets hasta que el usuario lo pida explícitamente.
- **Excepción clave:** si el usuario pide explícitamente usar `skills/ows-unity-flow.txt` para crear sprites para el trabajo, el agente DEBE ejecutarlo aunque la tarea sea chica (aplica a cualquier trabajo, sin importar tamaño ni alcance). No condicionarlo al tamaño, no postergarlo y no reemplazarlo por una recomendación.
- Si el usuario acepta o lo pide, ejecutar el skill `ows-unity-flow` (Playwright + Chrome real con perfil persistente). La recomendación de la regla 10 sigue aplicando si el trabajo lo amerita.

12. Anti-obviedades y coherencia del contenido (OBLIGATORIO)

- No mencionar ni explicar lo obvio. Una especificación funcional del usuario (por ejemplo, "la tienda sirve para comprar mejoras") es una instrucción de implementación, NO un texto para mostrar: nunca volcarla literalmente en descripciones de tienda, UI, eventos, noticias, changelogs ni documentación.
- No narrar con texto lo que ya muestra una animación o un elemento visual. Si una animación hace aparecer un planeta, no agregar carteles ni mensajes como "Planeta detectado" o "Señal planetaria detectada": es incoherente y redundante. La animación y ya está.
- Evitar etiquetas, mensajes o textos que no aporten información nueva o que contradigan lo que se ve en pantalla. Ante la duda, no agregar texto.
- Aplicar este criterio en todo el ecosistema: tiendas, descripciones, banners, tutoriales, eventos, noticias, changelogs y devlogs. Redactar de forma natural y contextual, sin calcar el pedido.

13. Changelog draft: recomendar, nunca ejecutar por iniciativa propia

- El agente PUEDE recomendar registrar el cambio en `changelog-drafts/` cuando lo considere relevante y no sea un ajuste mínimo (typo, color, un valor suelto).
- NUNCA crear, editar ni completar un changelog draft sin pedido explícito del usuario. La recomendación es el límite: si el usuario no lo pide, no se hace.
- Toda entrada del changelog describe la funcionalidad completa y terminada: cómo queda al final y funcionando. Nunca el recorrido ni los pasos intermedios.
- Si el usuario pidió modificar algo que ya figuraba, se reescribe esa entrada para reflejar cómo queda. No se agrega otra entrada para el mismo tema.
- Prohibido listar correcciones o añadidos sueltos ("se corrigió…", "se ajustó…", "se añadió soporte para…", "fix", "hotfix", "balance"). Lo arreglado o retocado se integra en la descripción de la funcionalidad o directamente no se menciona.
- Ejemplo: tienda nueva, después un precio corregido y más tarde un filtro por rareza → una sola entrada, "Tienda de mejoras con filtros por rareza", no tres líneas contando cada paso.
- El changelog es público: no puede quedar nada a medio hacer ni en desarrollo. Si una funcionalidad no está terminada, no se menciona; antes de sumar o editar una entrada, comprobar que describe el estado real del juego.
- Estas mismas reglas valen para notas de versión y novedades publicadas.

14. Builds y releases de Tauri y juegos Unity (OBLIGATORIO)

- Prohibido compilar, empaquetar o publicar builds/releases de proyectos Tauri (OWS Hub, OWS Store) y de juegos Unity (Wilder Gambit, Incremental Cosmic Odyssey, etc.) por iniciativa propia.
- Solo ejecutar un build/release cuando el usuario lo pida de forma explícita y directa. Haber terminado una tarea, tener cambios pendientes o "querer probar" NO es autorización.
- Si el pedido es ambiguo, preguntar antes de ejecutar cualquier build/release.

15. Captura del resultado (recomendado, no obligatorio)

- Cuando la herramienta o el entorno lo permitan, es recomendable adjuntar en la respuesta una captura de cómo se ve el resultado de la tarea realizada en el turno, para que el usuario no tenga que testearlo por su cuenta.
- Aplica sobre todo a cambios visuales (UI, escenas, animaciones, estilos, tiendas). Si el cambio no es visual o no se puede capturar, no es necesario forzarlo.
- Mostrar el estado final real: si algo no quedó como se esperaba, decirlo en la respuesta en lugar de presentar la captura como si estuviera bien.
- No bloquear la entrega ni ejecutar builds/releases no solicitados para conseguirla (ver regla 14).

16. Ventana de Unity siempre encima (OBLIGATORIO)

- Prohibido que cualquier script, herramienta o automatización del agente ponga la ventana principal de Unity en modo "siempre encima": nada de `WS_EX_TOPMOST`, `HWND_TOPMOST`, `SetWindowPos` con `HWND_TOPMOST`, `SetWindowLongPtr`/`GWLP_EXSTYLE` agregando `WS_EX_TOPMOST`, `TopMost = true` ni equivalentes.
- Aplica a scripts de editor (C#), PowerShell, Python, Node y herramientas temporales, aunque se borren después de usarlas. La ventana de Unity no debe quedar por encima de las demás por acción del agente.
- Antes de dar por terminada cualquier tarea que haya creado o modificado scripts de editor o automatización, verificar con `rg -i -g '*.cs' -g '*.ps1' -g '*.py' -g '*.js' -g '*.mjs' "WS_EX_TOPMOST|HWND_TOPMOST|TopMost"` que no quede ningún flag de ese tipo; si aparece, quitarlo.
- Si el usuario necesita ver algo en Unity, pedirle que cambie a la ventana o dejarlo en la respuesta; nunca forzar la ventana a estar encima.

17. Publicación de ows-admin en npm

- El token de npm está en `secrets/npm-token/token.txt` (raíz de OWS Unity) y copiado en `%USERPROFILE%\.npmrc` (cuenta `oceanandwildstudios`, con bypass 2FA). Publicar no pide login ni código.
- **Expira el 6 de marzo de 2027 (2027-03-06).** Antes de esa fecha: generar un token nuevo en https://www.npmjs.com/settings/oceanandwildstudios/tokens (Granular Access Token, Read and write, paquete `ows-admin`, Bypass 2FA), reemplazar el contenido de ese archivo y actualizar el `.npmrc` con:

  ```powershell
  $t = (Get-Content "C:\Users\Equipo\Desktop\OWS Unity\secrets\npm-token\token.txt" -Raw).Trim()
  npm config set //registry.npmjs.org/:_authToken $t
  ```

- Publicar: subir `version` en `web/OWS/admin/cli/package.json` y `VERSION` en `ows-admin.mjs`, y ejecutar `npm publish` desde `web/OWS/admin/cli`.
- Si el publish falla con 401 o 403, revisar primero el token y su vencimiento. `secrets/` está ignorado por git: el token nunca se commitea.

19. Unity MCP (MCP for Unity) en todos los proyectos Unity (OBLIGATORIO)

- Hay DOS puentes en este equipo y los dos sirven; hay que saber cuál está activo:
  1. El servidor HTTP de MCP for Unity escucha en `http://127.0.0.1:6500/mcp`. **El puerto 8080 NO es Unity**: lo ocupa otra app local (`node serve.mjs --port 8080`) y devuelve una página HTML, así que cualquier configuración que apunte a 8080 está mal (el `opencode.json` global todavía lo dice).
  2. La CLI de Unity tiene su propio puente MCP: `unity mcp --project-path "<ruta del proyecto>"` (`C:\Users\Equipo\AppData\Local\Unity\bin\unity.exe`, versión `1.0.0-beta.16`). Es lo que usa `opencode.json` dentro de Wilder Gambit, y es el que conviene cuando hay que fijar el proyecto exacto porque no depende del puerto.
- Estado real: tienen `com.coplaydev.unity-mcp` en `Packages/manifest.json` Wilder Gambit, Abyss Wake, Animal Duel, Doña Patada, Facility, Incremental Cosmic Odyssey (rama `beta`), Oceanic Runner, Sea Of Teeth, Wild Fireworks, WildSea Realms y WildWeapon Mayhem. No lo tienen y deben instalarlo antes de trabajar: No-Extinction - Wild Savage, Biome Mythos (Reservated Version), Stupid Zombies, Tower Defense (WeCode) y WildMind. OWS Hub y WaverNote no son Unity.
- Con varios Unity abiertos, elegir la instancia correcta con `set_active_instance` (`mcpforunity://instances` lista `Nombre@hash`). Nunca trabajar contra el editor activo por defecto sin comprobarlo.
- Cómo verificar con el puente y cómo instalarlo está en el `AGENTS.md` de cada proyecto (bloque «Unity MCP»); no repetirlo aquí.
