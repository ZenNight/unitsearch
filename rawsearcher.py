"""RAWSearcher v1.0 — Ponto de entrada principal (CLI e GUI).

Uso (recomendado rodar como Administrador para cobertura total):
    py -3 rawsearcher.py --gui
    py -3 rawsearcher.py
    py -3 rawsearcher.py --forense-total --html relatorio.html --json relatorio.json
    py -3 rawsearcher.py --verificar-json relatorio.json
"""

import sys

from unitsearch_core.cli import main

if __name__ == "__main__":
    sys.exit(main())
