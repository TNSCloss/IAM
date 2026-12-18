"""Validador de entropia de credenciais.

Alinhado à ISO/IEC 27001:2022 (A.5.17) e NIST SP 800-63B (5.1.1.2),
com verificação opcional de vazamentos via k-Anonymity (HIBP).
"""

import math
import re
from collections.abc import Iterable

from . import hibp
from .constantes import (
    HIBP_TIMEOUT_PADRAO,
    LEET_MAP,
    MIN_BITS_PRIVILEGIADO,
    MIN_BITS_USUARIO,
    RECOMENDACAO_VAZIA,
    TERMOS_PROIBIDOS,
)
from .modelos import ResultadoEntropia


class ValidadorEntropiaIAM:
    """Avalia a força real de uma credencial e sua conformidade corporativa."""

    MIN_BITS_USUARIO = MIN_BITS_USUARIO
    MIN_BITS_PRIVILEGIADO = MIN_BITS_PRIVILEGIADO
    TERMOS_PROIBIDOS = TERMOS_PROIBIDOS

    @staticmethod
    def calcular_pool(senha: str) -> int:
        """Retorna o tamanho do alfabeto (R) usado na credencial."""
        pool = 0
        if re.search(r"[a-z]", senha):
            pool += 26
        if re.search(r"[A-Z]", senha):
            pool += 26
        if re.search(r"[0-9]", senha):
            pool += 10
        if re.search(r"[^a-zA-Z0-9\s]", senha):
            pool += 33
        if re.search(r"\s", senha):
            pool += 1  # Suporte a passphrases com espaços
        return max(pool, 1)

    @classmethod
    def normalizar_leet(cls, senha: str) -> str:
        """Converte camuflagens simples (P@ssw0rd -> password) para busca de termos."""
        return senha.lower().translate(LEET_MAP)

    @staticmethod
    def _tem_sequencia_caracteres(senha: str, minimo: int = 4) -> bool:
        """Detecta sequências ascendentes/descendentes (1234, abcd, 9876...).

        Para dígitos, sequências de 3 já contam (ex.: 123 em P@ssw0rd123!);
        para letras, exige 4 para reduzir falsos positivos em palavras.
        """
        baixa = senha.lower()
        for tamanho in (minimo, 3):
            for i in range(len(baixa) - tamanho + 1):
                trecho = baixa[i:i + tamanho]
                if not (trecho.isascii() and (trecho.isalpha() or trecho.isdigit())):
                    continue
                if tamanho == 3 and not trecho.isdigit():
                    continue
                difs = [ord(b) - ord(a) for a, b in zip(trecho, trecho[1:])]
                if all(d == 1 for d in difs) or all(d == -1 for d in difs):
                    return True
        return False

    @staticmethod
    def _tem_bloco_repetido(senha: str) -> bool:
        """Detecta blocos repetidos, como abcabc ou 1212."""
        return re.search(r"(.{2,4})\1+", senha.lower()) is not None

    @classmethod
    def _extrair_tokens_contexto(cls, contexto: str | Iterable[str] | None) -> list[str]:
        """Separa nomes, e-mails e termos do contexto em tokens pesquisáveis."""
        if contexto is None:
            return []
        bruto = [contexto] if isinstance(contexto, str) else list(contexto)
        tokens: list[str] = []
        vistos: set[str] = set()
        for item in bruto:
            if not item:
                continue
            for token in re.findall(r"[^\W_]+", str(item).casefold(), flags=re.UNICODE):
                if len(token) >= 3 and token not in vistos:
                    vistos.add(token)
                    tokens.append(token)
        return tokens

    @classmethod
    def verificar_vazamento_k_anonymity(
        cls, senha: str, timeout: float = HIBP_TIMEOUT_PADRAO
    ) -> tuple[int, str | None]:
        """Delega a consulta k-Anonymity ao módulo hibp."""
        return hibp.verificar_vazamento(senha, timeout=timeout)

    @classmethod
    def _montar_recomendacoes(
        cls,
        *,
        comprimento: int,
        entropia_efetiva: float,
        ocorrencias: int,
        alertas: list[str],
        aprovada_usuario: bool,
        aprovada_pam: bool,
        limite_usuario: float,
        limite_pam: float,
    ) -> list[str]:
        if comprimento == 0:
            return [RECOMENDACAO_VAZIA]

        recomendacoes: list[str] = []
        if ocorrencias > 0:
            recomendacoes.append(
                "Troque esta credencial imediatamente: ela aparece em vazamentos públicos."
            )
        elif not aprovada_usuario:
            if comprimento < 16:
                recomendacoes.append(
                    "Use pelo menos 16 caracteres ou uma passphrase de 4 a 5 palavras."
                )
            if any("termo previsível" in a for a in alertas):
                recomendacoes.append(
                    "Evite palavras de dicionário, nomes, marcas e termos da empresa."
                )
            if any(
                chave in a
                for a in alertas
                for chave in ("ano calendário", "sequência", "repetição", "bloco")
            ):
                recomendacoes.append(
                    "Evite anos, sequências (1234, abcd) e caracteres repetidos."
                )
            if comprimento >= 16 and not recomendacoes:
                recomendacoes.append(
                    f"Aumente a variedade de caracteres para passar de {limite_usuario:.0f} bits."
                )
        elif not aprovada_pam:
            recomendacoes.append(
                f"Para conta privilegiada/PAM, mire em {limite_pam:.0f} bits ou mais "
                "(senha aleatória de 22+ caracteres ou passphrase de 6+ palavras)."
            )

        if any("HIBP" in a for a in alertas):
            recomendacoes.append(
                "Não foi possível consultar o HIBP; tente de novo ou valide em modo offline."
            )

        if aprovada_pam:
            recomendacoes.append(
                "Boa: atende também a contas privilegiadas. Guarde em cofre e não reutilize."
            )

        return recomendacoes

    @classmethod
    def avaliar_credencial(
        cls,
        senha: str,
        checar_vazamento: bool = True,
        contexto: str | Iterable[str] | None = None,
        timeout: float = HIBP_TIMEOUT_PADRAO,
        min_bits_usuario: float | None = None,
        min_bits_privilegiado: float | None = None,
    ) -> ResultadoEntropia:
        """Avalia uma credencial e devolve o resultado completo.

        ``contexto`` aceita texto ou lista (nome de usuário, e-mail, empresa,
        projeto). Termos do contexto encontrados na senha recebem penalidade,
        seguindo a orientação do NIST de bloquear dados pessoais/da organização.
        """
        alertas: list[str] = []
        comprimento = len(senha)
        limite_usuario = cls.MIN_BITS_USUARIO if min_bits_usuario is None else min_bits_usuario
        limite_pam = (
            cls.MIN_BITS_PRIVILEGIADO
            if min_bits_privilegiado is None
            else min_bits_privilegiado
        )

        if comprimento == 0:
            return ResultadoEntropia(
                entropia_teorica_bits=0.0,
                entropia_efetiva_bits=0.0,
                tamanho_pool=0,
                comprimento=0,
                ocorrencias_vazamento=0,
                nivel_conformidade="CRÍTICO",
                aprovada_usuario_comum=False,
                aprovada_conta_privilegiada=False,
                alertas=["A senha não pode estar vazia."],
                pontuacao=0,
                verificacao_hibp="nao_consultada",
                recomendacoes=[RECOMENDACAO_VAZIA],
            )

        # 1. Entropia teórica: E = L * log2(R)
        pool = cls.calcular_pool(senha)
        entropia_teorica = comprimento * math.log2(pool)
        entropia_efetiva = entropia_teorica

        # 2. Penalizações de previsibilidade (NIST SP 800-63B)
        senha_lower = senha.lower()
        senha_leet = cls.normalizar_leet(senha)

        termos_encontrados: set[str] = set()
        for termo in sorted(cls.TERMOS_PROIBIDOS, key=len, reverse=True):
            if termo in senha_lower or termo in senha_leet:
                if any(termo in outro for outro in termos_encontrados):
                    continue
                termos_encontrados.add(termo)
                entropia_efetiva -= 25.0
                alertas.append(f"Contém termo previsível ou de dicionário ('{termo}').")

        tokens_contexto = cls._extrair_tokens_contexto(contexto)
        for token in tokens_contexto:
            if token in termos_encontrados:
                continue
            if token in senha_lower or token in senha_leet:
                entropia_efetiva -= 25.0
                alertas.append(
                    f"Contém dado pessoal ou do contexto ('{token}')."
                )

        repeticoes = len(re.findall(r"(.)\1{2,}", senha))
        if repeticoes > 0:
            entropia_efetiva -= repeticoes * 12.0
            alertas.append("Contém repetição sequencial de caracteres.")

        if cls._tem_bloco_repetido(senha):
            entropia_efetiva -= 12.0
            alertas.append("Contém bloco de caracteres repetido.")

        if cls._tem_sequencia_caracteres(senha):
            entropia_efetiva -= 10.0
            alertas.append("Contém sequência previsível de caracteres.")

        if re.search(r"(19\d{2}|20\d{2})", senha):
            entropia_efetiva -= 15.0
            alertas.append("Contém padrão de ano calendário.")

        if comprimento >= 16 and len(alertas) == 0:
            entropia_efetiva += 10.0  # Bônus para passphrases longas

        # 3. Verificação de vazamentos via k-Anonymity
        ocorrencias = 0
        verificacao_hibp = "nao_consultada"
        if checar_vazamento:
            ocorrencias, aviso_api = cls.verificar_vazamento_k_anonymity(
                senha, timeout=timeout
            )
            if aviso_api:
                alertas.append(aviso_api)
                verificacao_hibp = "erro"
            if ocorrencias > 0:
                entropia_efetiva = 0.0
                verificacao_hibp = "vazada"
                alertas.insert(
                    0,
                    "BLOQUEIO CRÍTICO (NIST SP 800-63B): esta senha já foi exposta em "
                    f"{ocorrencias:,} vazamentos de dados.",
                )
            elif verificacao_hibp != "erro":
                verificacao_hibp = "ok"

        entropia_efetiva = max(round(entropia_efetiva, 2), 0.0)
        entropia_teorica = round(entropia_teorica, 2)

        # 4. Classificação de conformidade GRC
        if ocorrencias > 0 or entropia_efetiva < 32:
            nivel = "CRÍTICO (Rejeitada)"
        elif entropia_efetiva < 60:
            nivel = "FRACO"
        elif entropia_efetiva < 80:
            nivel = "MÉDIO (Insuficiente para Corporativo)"
        elif entropia_efetiva < 128:
            nivel = "FORTE (Conformidade Padrão)"
        else:
            nivel = "MUITO FORTE (Conformidade PAM/Crítico)"

        sem_vazamento = ocorrencias == 0
        aprovada_usuario = sem_vazamento and entropia_efetiva >= limite_usuario
        aprovada_pam = sem_vazamento and entropia_efetiva >= limite_pam

        pontuacao = (
            0
            if ocorrencias > 0
            else min(100, int(round(entropia_efetiva / limite_pam * 100)))
        )

        recomendacoes = cls._montar_recomendacoes(
            comprimento=comprimento,
            entropia_efetiva=entropia_efetiva,
            ocorrencias=ocorrencias,
            alertas=alertas,
            aprovada_usuario=aprovada_usuario,
            aprovada_pam=aprovada_pam,
            limite_usuario=limite_usuario,
            limite_pam=limite_pam,
        )

        return ResultadoEntropia(
            entropia_teorica_bits=entropia_teorica,
            entropia_efetiva_bits=entropia_efetiva,
            tamanho_pool=pool,
            comprimento=comprimento,
            ocorrencias_vazamento=ocorrencias,
            nivel_conformidade=nivel,
            aprovada_usuario_comum=aprovada_usuario,
            aprovada_conta_privilegiada=aprovada_pam,
            alertas=alertas,
            pontuacao=pontuacao,
            verificacao_hibp=verificacao_hibp,
            recomendacoes=recomendacoes,
        )
