"""Gerador criptograficamente seguro de credenciais (CSPRNG)."""

import secrets
import string

from .constantes import SIMBOLOS, WORDLIST


class GeradorCredenciaisIAM:
    """Gera senhas aleatórias e passphrases usando o módulo secrets."""

    WORDLIST = WORDLIST

    @classmethod
    def gerar_senha_aleatoria(cls, comprimento: int = 22) -> str:
        """Gera uma senha com pelo menos um char de cada classe e embaralha."""
        todos = string.ascii_lowercase + string.ascii_uppercase + string.digits + SIMBOLOS

        chars = [
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.digits),
            secrets.choice(SIMBOLOS),
        ]
        chars.extend(secrets.choice(todos) for _ in range(comprimento - len(chars)))
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars)

    @classmethod
    def gerar_passphrase(cls, qtd_palavras: int = 5, separador: str = "-") -> str:
        """Gera uma passphrase memorável com sufixo numério de 2 dígitos."""
        escolhidas = [secrets.choice(cls.WORDLIST) for _ in range(qtd_palavras)]
        escolhidas[0] = escolhidas[0].capitalize()
        sufixo_num = secrets.randbelow(90) + 10
        return f"{separador.join(escolhidas)}{separador}{sufixo_num}"
