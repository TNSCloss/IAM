"""Gerador criptograficamente seguro de credenciais (CSPRNG)."""

import secrets
import string

from .constantes import SIMBOLOS, WORDLIST


class GeradorCredenciaisIAM:
    """Gera senhas aleatórias e passphrases usando o módulo secrets."""

    WORDLIST = WORDLIST
    CARACTERES_AMBIGUOS = "Il1O0o"

    @classmethod
    def gerar_senha_aleatoria(
        cls,
        comprimento: int = 22,
        *,
        evitar_ambiguos: bool = False,
    ) -> str:
        """Gera uma senha com pelo menos um char de cada classe e embaralha.

        ``comprimento`` precisa ser >= 4 para conter as quatro classes.
        Com ``evitar_ambiguos=True``, remove I, l, 1, O, 0 e o minúsculo.
        """
        if comprimento < 4:
            raise ValueError("O comprimento da senha deve ser pelo menos 4.")

        minusculas = string.ascii_lowercase
        maiusculas = string.ascii_uppercase
        digitos = string.digits
        simbolos = SIMBOLOS

        if evitar_ambiguos:
            ambiguos = set(cls.CARACTERES_AMBIGUOS)
            minusculas = "".join(c for c in minusculas if c not in ambiguos)
            maiusculas = "".join(c for c in maiusculas if c not in ambiguos)
            digitos = "".join(c for c in digitos if c not in ambiguos)
            simbolos = "".join(c for c in simbolos if c not in ambiguos)

        todos = minusculas + maiusculas + digitos + simbolos
        chars = [
            secrets.choice(minusculas),
            secrets.choice(maiusculas),
            secrets.choice(digitos),
            secrets.choice(simbolos),
        ]
        chars.extend(secrets.choice(todos) for _ in range(comprimento - len(chars)))
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    @classmethod
    def gerar_passphrase(
        cls,
        qtd_palavras: int = 5,
        separador: str = "-",
        *,
        sufixo_numerico: bool = True,
        capitalizar: bool = True,
    ) -> str:
        """Gera uma passphrase memorável.

        Por padrão usa ``qtd_palavras`` palavras, separador ``-``, a primeira
        palavra capitalizada e um sufixo de 2 dígitos (comportamento histórico).
        """
        if qtd_palavras < 1:
            raise ValueError("A passphrase deve ter pelo menos 1 palavra.")
        if separador.isalnum() or "\n" in separador or "\r" in separador:
            raise ValueError("O separador deve ser pontuação/espaço, não letras ou números.")

        escolhidas = [secrets.choice(cls.WORDLIST) for _ in range(qtd_palavras)]
        if capitalizar and escolhidas:
            escolhidas[0] = escolhidas[0].capitalize()

        frase = separador.join(escolhidas)
        if sufixo_numerico:
            sufixo_num = secrets.randbelow(90) + 10
            frase = f"{frase}{separador}{sufixo_num}"
        return frase
