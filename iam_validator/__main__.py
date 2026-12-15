"""Interface de linha de comando: python -m iam_validator"""

import argparse
import json
import sys

from . import GeradorCredenciaisIAM, ValidadorEntropiaIAM
from .modelos import ResultadoEntropia

# Garante acentos corretos em terminais Windows modernos
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def _imprimir_relatorio(senha: str, res: ResultadoEntropia) -> None:
    print("=" * 62)
    print("VALIDADOR DE ENTROPIA IAM — ISO 27001 / NIST SP 800-63B")
    print("=" * 62)
    print(f"Credencial : {senha}")
    print(f"Status     : {res.nivel_conformidade}")
    print(f"Entropia   : {res.entropia_efetiva_bits} bits efetivos "
          f"/ {res.entropia_teorica_bits} bits teóricos")
    print(f"Pool / tam.: {res.tamanho_pool} caracteres / {res.comprimento} posições")
    print(f"Vazamentos : {res.ocorrencias_vazamento:,}".replace(",", "."))
    print(f"Usuário    : {'APROVADA' if res.aprovada_usuario_comum else 'REPROVADA'} (>= 80 bits)")
    print(f"PAM        : {'APROVADA' if res.aprovada_conta_privilegiada else 'REPROVADA'} (>= 128 bits)")
    if res.alertas:
        print("Alertas:")
        for alerta in res.alertas:
            print(f"  - {alerta}")
    else:
        print("Alertas: nenhum.")
    print("=" * 62)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="iam_validator",
        description="Validador e gerador de entropia de credenciais (ISO 27001 / NIST 800-63B).",
    )
    parser.add_argument("senha", nargs="?", help="credencial a ser avaliada")
    parser.add_argument("-g", "--gerar-senha", type=int, metavar="N",
                        help="gera uma senha aleatória de N caracteres")
    parser.add_argument("-p", "--gerar-passphrase", type=int, metavar="N",
                        help="gera uma passphrase com N palavras")
    parser.add_argument("--no-hibp", action="store_true",
                        help="não consulta a API externa do HIBP")
    parser.add_argument("--json", action="store_true",
                        help="saída em JSON")
    args = parser.parse_args(argv)

    if args.gerar_senha:
        senha = GeradorCredenciaisIAM.gerar_senha_aleatoria(args.gerar_senha)
        print(f"Credencial gerada: {senha}")
    elif args.gerar_passphrase:
        senha = GeradorCredenciaisIAM.gerar_passphrase(args.gerar_passphrase)
        print(f"Passphrase gerada: {senha}")
    elif args.senha:
        senha = args.senha
    elif sys.stdin.isatty():
        senha = input("Digite a credencial para avaliar: ").strip()
    else:
        parser.error("informe uma credencial ou use --gerar-senha / --gerar-passphrase")

    res = ValidadorEntropiaIAM.avaliar_credencial(
        senha, checar_vazamento=not args.no_hibp
    )

    if args.json:
        print(json.dumps(res.para_dict(), ensure_ascii=False, indent=2))
    else:
        _imprimir_relatorio(senha, res)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
