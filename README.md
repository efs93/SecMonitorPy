# SecMonitorPy
Recolecta el archivo hosts, los archivos en las carpetas de inicio (Startup de usuario y ProgramData) y las entradas de autoarranque en el Registro (HKCU y HKLM Run), calculando hashes SHA-256 (en bloques de 64 KB para archivos). En donde realiza un print de los ejecutables al iniciar windows y compara el inicio con uno nuevo con cmd check
