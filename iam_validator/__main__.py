"""Interface de linha de comando: python -m iam_validator"""

import argparse
import getpass
import json
import sys

from . import GeradorCredenciaisIAM, ValidadorEntropiaIAM, __version__
from .modelos import ResultadoEntropia

# Garante acentos corretos em terminais Windows modernos
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass


def _imprimir_relatorio(senha: str, res: ResultadoEntropia) -> None:
    print("=" * 62)
    print("VALIDADOR DE ENTROPIA IAM — ISO 27001 / NIST SP 800-63B")
    print("=" * 62)
    print(f"Credencial : {senha}")
    print(f"Status     : {res.nivel_conformidade}")
    print(f"Pontuação  : {res.pontuacao}/100")
    print(f"Entropia   : {res.entropia_efetiva_bits} bits efetivos "
          f"/ {res.entropia_teorica_bits} bits teóricos")
    print(f"Pool / tam.: {res.tamanho_pool} caracteres / {res.comprimento} posições")
    print(f"Vazamentos : {res.ocorrencias_vazamento:,}".replace(",", "."))
    print(f"Usuário    : {'APROVADA' if res.aprovada_usuario_comum else 'REPROVADA'} (>={ValidadorEntropiaIAM.MIN_BITS_USUARIO:.0f} bits)")
    print(f"PAM        : {'APROVADA' if res.aprovada_conta_privilegiada else 'REPROVADA'} (>={ValidadorEntropiaIAM.MIN_BITS_PRIVILEGIADO:.0f} bits)")
    print(f"HIBP       : {res.verificacao_hibp}")
    if res.alertas:
        print("Alertas:")
        for alerta in res.alertas:
            print(f"  - {alerta}")
    else:
        print("Alertas: nenhum.")
    if res.recomendacoes:
        print("Recomendações:")
        for recomendacao in res.recomendacoes:
            print(f"  - {recomendacao}")
    print("=" * 62)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="iam_validator",
        description="Validador e gerador de entropia de credenciais (ISO 27001 / NIST 800-63B).",
    )
    parser.add_argument("--versao", "--version", action="version",
                        version=f"iam_validator {__version__}")
    parser.add_argument("senha", nargs="?", help="credencial a ser avaliada")
    parser.add_argument("-g", "--gerar-senha", type=int, metavar="N",
                        help="gera uma senha aleatória de N caracteres")
    parser.add_argument("-p", "--gerar-passphrase", type=int, metavar="N",
                        help="gera uma passphrase com N palavras")
    parser.add_argument("--sem-numero", action="store_true",
                        help="na passphrase, não adiciona o sufixo numérico")
    parser.add_argument("--evitar-ambiguos", action="store_true",
                        help="remove caracteres ambíguos (I, l, 1, O, 0) da senha gerada")
    parser.add_argument("--no-hibp", action="store_true",
                        help="não consulta a API externa do HIBP")
    parser.add_argument("--contexto", action="append", default=[], metavar="TERMO",
                        help="nome/e-mail/empresa a penalizar se aparecer na senha (repetível)")
    parser.add_argument("--timeout", type=float, default=3.0, metavar="SEG",
                        help="timeout da consulta ao HIBP em segundos (padrão: 3)")
    parser.add_argument("--min-usuario", type=float, metavar="BITS",
                        help="limiar de aprovação para usuário comum (padrão: 80)")
    parser.add_argument("--min-pam", type=float, metavar="BITS",
                        help="limiar de aprovação para conta privilegiada (padrão: 128)")
    parser.add_argument("--falhar-reprovada", action="store_true",
                        help="retorna código de saída 2 quando a senha não for aprovada para usuário comum")
    parser.add_argument("--ocultar", action="store_true",
                        help="não mostra a credencial no relatório")
    parser.add_argument("--json", action="store_true",
                        help="saída em JSON")
    args = parser.parse_args(argv)

    try:
        if args.gerar_senha:
            senha = GeradorCredenciaisIAM.gerar_senha_aleatoria(
                args.gerar_senha, evitar_ambiguos=args.evitar_ambiguos
            )
            if not args.json:
                print(f"Credencial gerada: {senha}")
        elif args.gerar_passphrase:
            senha = GeradorCredenciaisIAM.gerar_passphrase(
                args.gerar_passphrase, sufixo_numerico=not args.sem_numero
            )
            if not args.json:
                print(f"Passphrase gerada: {senha}")
        elif args.senha:
            senha = args.senha
        elif sys.stdin.isatty():
            try:
                senha = getpass.getpass("Digite a credencial para avaliar: ")
            except Exception:
                senha = input("Digite a credencial para avaliar: ")
        else:
            senha = sys.stdin.read().rstrip("\r\n")
            if not senha:
                parser.error("informe uma credencial ou use --gerar-senha / --gerar-passphrase")
    except ValueError as exc:
        parser.error(str(exc))

    res = ValidadorEntropiaIAM.avaliar_credencial(
        senha,
        checar_vazamento=not args.no_hibp,
        contexto=args.contexto or None,
        timeout=args.timeout,
        min_bits_usuario=args.min_usuario,
        min_bits_privilegiado=args.min_pam,
    )

    if args.json:
        print(json.dumps(res.para_dict(), ensure_ascii=False, indent=2))
    elif args.ocultar:
        _imprimir_relatorio("*" * len(senha), res)
    else:
        _imprimir_relatorio(senha, res)

    if args.falhar_reprovada and not res.aprovada_usuario_comum:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
