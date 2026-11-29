"""Resume un SBOM CycloneDX JSON.

Uso:
  python scripts/sbom_summary.py reports/sbom.cdx.json requirements.in
  python scripts/sbom_summary.py reports/sbom.cdx.json requirements.in --find starlette

Con --find se muestra como localizar una dependencia afectada por una alerta
posterior: version instalada, purl y que componentes dependen de ella.
"""
import json
import re
import sys
from pathlib import Path

TOOLING = {"pip", "setuptools", "wheel"}


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def main() -> None:
    sbom_path, req_in = sys.argv[1], sys.argv[2]
    find = sys.argv[sys.argv.index("--find") + 1] if "--find" in sys.argv else None

    sbom = json.loads(Path(sbom_path).read_text(encoding="utf-8"))
    direct = set()
    for line in Path(req_in).read_text(encoding="utf-8").splitlines():
        name = re.split(r"[<>=!~\[;#\s]", line.strip(), maxsplit=1)[0]
        if name:
            direct.add(norm(name))

    comps = {c["bom-ref"]: c for c in sbom.get("components", [])}
    name_of = {ref: c["name"] for ref, c in comps.items()}

    print(f"Formato: {sbom['bomFormat']} {sbom['specVersion']}")
    print(f"Serial:  {sbom.get('serialNumber', '-')}")
    print(f"Total de componentes: {len(comps)}\n")
    print(f"{'Componente':26} {'Version':12} {'Tipo':12} purl")
    print("-" * 90)
    for c in sorted(comps.values(), key=lambda c: norm(c["name"])):
        n = norm(c["name"])
        kind = "DIRECTA" if n in direct else ("herramienta" if n in TOOLING else "transitiva")
        print(f"{c['name']:26} {c.get('version', ''):12} {kind:12} {c.get('purl', '')}")

    print("\nGrafo de dependencias (componente -> depende de):")
    reverse: dict[str, list[str]] = {}
    for dep in sbom.get("dependencies", []):
        children = dep.get("dependsOn", [])
        for child in children:
            reverse.setdefault(child, []).append(dep["ref"])
        if children and dep["ref"] in comps:
            print(f"  {name_of[dep['ref']]} -> {', '.join(name_of.get(x, x) for x in children)}")

    if find:
        print(f"\n=== Busqueda de '{find}' (simulacion de alerta posterior) ===")
        hits = [ref for ref, c in comps.items() if norm(c["name"]) == norm(find)]
        if not hits:
            print("No esta en el inventario: la alerta no aplica a esta version de la aplicacion.")
        for ref in hits:
            c = comps[ref]
            print(f"Encontrado: {c['name']} {c.get('version')}  purl={c.get('purl')}")
            parents = [name_of.get(p, p) for p in reverse.get(ref, [])]
            print(f"Lo requieren: {', '.join(parents) if parents else '(dependencia directa / raiz)'}")


if __name__ == "__main__":
    main()
