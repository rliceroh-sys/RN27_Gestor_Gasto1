# RN27 Gestión de Gasto

App web para llevar gastos fijos, gastos diarios y ahorros, con varios usuarios,
rol de administrador y base de datos propia (SQLite).

## Requisitos
- Python 3.8 o superior. No hay que instalar nada más.

## Cómo iniciarla
1. Abre esta carpeta en Visual Studio Code (Archivo → Abrir carpeta).
2. Abre la terminal (Ctrl + ñ) y ejecuta:

       python server.py        (en Windows también: py server.py)

3. Abre en el navegador: http://localhost:8000
4. La primera vez te pide crear la cuenta de **administrador**.
   Después, desde **Más → Crear usuario**, creas las cuentas de los demás.

## Uso desde otros celulares o computadores
Si están conectados al mismo WiFi, entra desde el otro equipo a
`http://IP-DE-TU-COMPUTADOR:8000` (ej. http://192.168.1.15:8000).
Para ver tu IP: `ipconfig` (Windows) o `ifconfig` (Mac/Linux).
Para usarla por internet, ponla detrás de un servicio con HTTPS (Caddy, Nginx,
Render, Railway, un VPS, etc.). No la expongas a internet sin HTTPS.

## Archivos
- `server.py`        Servidor y API (usuarios, sesiones, gastos).
- `static/index.html` Interfaz de la app.
- `gastos.db`        Base de datos. Se crea sola al iniciar. **Copia este archivo para hacer respaldo.**

## Seguridad incluida
- Contraseñas guardadas con PBKDF2-SHA256 y sal propia (nunca en texto plano).
- Sesiones con token que vencen a los 30 días; al cambiar una contraseña se cierran las demás sesiones de esa persona.
- Bloqueo de 1 minuto tras 5 intentos de contraseña fallidos.
- Solo el administrador crea usuarios, cambia claves y elimina cuentas.

## Opciones
Puedes cambiar el puerto con la variable PORT (ej. `PORT=9000 python server.py`)
y la ruta de la base de datos con RN27_DB.
Para detener el servidor: Ctrl + C en la terminal.
