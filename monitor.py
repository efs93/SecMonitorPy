"""Monitor básico de integridad y persistencia en Windows.

Toma una fotografía inicial (línea base) de elementos clave de inicio y del
archivo hosts, y luego permite compararla contra el estado actual para
detectar agregados, eliminados o cambios de hash SHA-256.
"""

import argparse
import hashlib
import json
import os
import sys
import winreg
from datetime import datetime, timezone
from pathlib import Path


def get_base_dir() -> Path:
    """Devuelve el Escritorio si está compilado como .exe, o la carpeta del script."""
    if getattr(sys, "frozen", False):
        return Path.home() / "Desktop"
    return Path(__file__).resolve().parent

# Rutas base del proyecto: se calculan relativas a la ubicación de este script
# para que funcione sin importar desde qué carpeta se invoque.
BASE_DIR = get_base_dir()
DATA_DIR = BASE_DIR / "data"
BASELINE_FILE = DATA_DIR / "baseline.json"


def sha256_file(path: Path) -> str | None:
    """Calcula el hash SHA-256 de un archivo leyéndolo por bloques.

    Leer en chunks de 64 KB evita cargar archivos grandes completos en RAM.
    Devuelve None si el archivo no puede abrirse (permisos, bloqueo, etc.).
    """
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def collect_hosts() -> dict[str, dict]:
    """Recolecta el estado y hash SHA-256 del archivo hosts de Windows."""
    hosts_path = Path(r"C:\Windows\System32\drivers\etc\hosts")
    return {
        "hosts_file": {
            "path": str(hosts_path),
            "exists": hosts_path.exists(),
            "sha256": sha256_file(hosts_path) if hosts_path.exists() else None,
        }
    }


def collect_startup_folders() -> dict[str, dict]:
    """Recolecta los archivos presentes en las carpetas de inicio (Startup).

    Revisa tanto el Startup del usuario actual (%APPDATA%) como el común
    a todos los usuarios (%PROGRAMDATA%).
    """
    folders = [
        Path(os.environ.get("APPDATA", ""))
        / r"Microsoft\Windows\Start Menu\Programs\Startup",
        Path(os.environ.get("PROGRAMDATA", ""))
        / r"Microsoft\Windows\Start Menu\Programs\StartUp",
    ]
    entries: dict[str, dict] = {}
    for folder in folders:
        if not folder.exists():
            continue
        for item in folder.iterdir():
            if item.is_file():
                key = f"startup:{item}"
                entries[key] = {
                    "path": str(item),
                    "sha256": sha256_file(item),
                }
    return entries


def collect_run_keys() -> dict[str, dict]:
    """Recolecta las entradas de autoarranque en las claves Run del Registro.

    Consulta HKCU (usuario actual) y HKLM (equipo) en modo solo lectura.
    Guarda el valor original y un SHA-256 del texto del comando para detectar
    cambios rápidos en la línea base.
    """
    targets = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
    ]
    entries: dict[str, dict] = {}
    for hive, subkey, label in targets:
        try:
            # KEY_READ evita pedir permisos de escritura innecesarios.
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                # QueryInfoKey devuelve (subclaves, valores, última_modificación).
                count = winreg.QueryInfoKey(key)[1]
                for i in range(count):
                    name, value, _ = winreg.EnumValue(key, i)
                    entry_id = f"reg:{label}:{name}"
                    entries[entry_id] = {
                        "value": str(value),
                        "sha256": hashlib.sha256(str(value).encode("utf-8")).hexdigest(),
                    }
        except OSError:
            # Si una clave no existe o no es accesible, continúa con la siguiente.
            continue
    return entries


def take_snapshot() -> dict:
    """Agrupa todas las fuentes de persistencia en un único diccionario fechable."""
    items: dict[str, dict] = {}
    items.update(collect_hosts())
    items.update(collect_startup_folders())
    items.update(collect_run_keys())
    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "items": items,
    }


def cmd_init() -> None:
    """Genera y guarda la línea base inicial en data/baseline.json."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    snapshot = take_snapshot()
    BASELINE_FILE.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")
    print(f"Línea base guardada en {BASELINE_FILE} ({len(snapshot['items'])} elementos).")


def cmd_check() -> None:
    """Compara el estado actual contra baseline.json y genera un reporte JSON."""
    if not BASELINE_FILE.exists():
        raise SystemExit("No existe baseline.json. Ejecuta primero: python monitor.py init")

    baseline = json.loads(BASELINE_FILE.read_text(encoding="utf-8")).get("items", {})
    current = take_snapshot().get("items", {})

    # Operaciones de conjuntos (set) para calcular diferencias entre claves:
    added = sorted(set(current) - set(baseline))      # Nuevas entradas
    removed = sorted(set(baseline) - set(current))    # Entradas que desaparecieron
    modified = sorted(
        k
        for k in (set(current) & set(baseline))
        if current[k].get("sha256") != baseline[k].get("sha256")
    )

    report = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "added": {k: current[k] for k in added},
        "removed": {k: baseline[k] for k in removed},
        "modified": {k: {"before": baseline[k], "after": current[k]} for k in modified},
    }

    # Nombre con marca de tiempo local para conservar el historial de auditorías.
    report_name = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    report_path = DATA_DIR / report_name
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Resumen en consola para lectura rápida.
    print(f"Agregados: {len(added)} | Eliminados: {len(removed)} | Modificados: {len(modified)}")
    for k in added:
        print(f"  [+] {k}")
    for k in removed:
        print(f"  [-] {k}")
    for k in modified:
        print(f"  [~] {k}")
    print(f"Reporte guardado en {report_path}")


def main() -> None:
    """Configura la CLI (init / check) y despacha el subcomando elegido."""
    parser = argparse.ArgumentParser(description="Monitor básico de integridad y persistencia")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="Genera la línea base inicial")
    sub.add_parser("check", help="Compara el estado actual contra la línea base")
    args = parser.parse_args()

    if args.command == "init":
        cmd_init()
    elif args.command == "check":
        cmd_check()


if __name__ == "__main__":
    main()