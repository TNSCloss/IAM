"""Launcher da interface gráfica do validador/gerador IAM.

Tenta abrir primeiro a interface GTK4 (gtk_app.py). Se PyGObject/GTK4 não
estiver disponível no sistema, mantém o app Tkinter (tk_app.py) como fallback
e informa o motivo. Use IAM_UI=tk para forçar o Tkinter ou IAM_UI=gtk para
exigir GTK4.

Uso: python desktop_app.py
"""

from __future__ import annotations

import os
import sys


def main(argv: list[str] | None = None) -> int:
    escolha = os.environ.get("IAM_UI", "").strip().lower()

    if escolha != "tk":
        try:
            import gtk_app

            if getattr(gtk_app, "_ERRO_IMPORT", None) is not None:
                raise ImportError(gtk_app._ERRO_IMPORT)
            return int(gtk_app.main(argv) or 0)
        except (ImportError, ValueError) as exc:
            if escolha == "gtk":
                print(
                    "GTK4 não está disponível e IAM_UI=gtk foi definido. "
                    f"Detalhe: {exc}",
                    file=sys.stderr,
                )
                return 1
            print(
                "GTK4/PyGObject não encontrado; abrindo a interface Tkinter. "
                f"({exc})\nPara usar GTK4, veja a seção de instalação no README.",
                file=sys.stderr,
            )

    try:
        import tk_app
    except Exception as exc:
        print(
            "Não foi possível abrir o fallback Tkinter: "
            f"{exc}\nNo Linux, instale 'python3-tk'. Use a CLI com "
            "'python3 -m iam_validator' ou instale o GTK4 (veja o README).",
            file=sys.stderr,
        )
        return 1

    return int(tk_app.main() or 0)


if __name__ == "__main__":
    raise SystemExit(main())
