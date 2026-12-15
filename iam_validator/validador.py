"""Validador de entropia de credenciais.

Alinhado à ISO/IEC 27001:2022 (A.5.17) e NIST SP 800-63B (5.1.1.2),
com verificação opcional de vazamentos via k-Anonymity (HIBP).
"""

import math
import re

from . import hibp
from .constantes import MIN_BITS_PRIVILEGIADO, MIN_BITS_USUARIO, TERMOS_PROIBIDOS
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
    def verificar_vazamento_k_anonymity(
        cls, senha: str, timeout: float = 3.0
    ) -> tuple[int, str | None]:
        """Delega a consulta k-Anonymity ao módulo hibp."""
        return hibp.verificar_vazamento(senha, timeout=timeout)

    @classmethod
    def avaliar_credencial(
        cls, senha: str, checar_vazamento: bool = True
    ) -> ResultadoEntropia:
        """Avalia uma credencial e devolve o resultado completo."""
        alertas: list[str] = []
        comprimento = len(senha)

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
            )

        # 1. Entropia teórica: E = L * log2(R)
        pool = cls.calcular_pool(senha)
        entropia_teorica = comprimento * math.log2(pool)
        entropia_efetiva = entropia_teorica

        # 2. Penalizações de previsibilidade (NIST SP 800-63B)
        senha_lower = senha.lower()

        for termo in cls.TERMOS_PROIBIDOS:
            if termo in senha_lower:
                entropia_efetiva -= 25.0
                alertas.append(f"Contém termo previsível ou de dicionário ('{termo}').")

        repeticoes = len(re.findall(r"(.)\1{2,}", senha))
        if repeticoes > 0:
            entropia_efetiva -= repeticoes * 12.0
            alertas.append("Contém repetição sequencial de caracteres.")

        if re.search(r"(19\d{2}|20\d{2})", senha):
            entropia_efetiva -= 15.0
            alertas.append("Contém padrão de ano calendário.")

        if comprimento >= 16 and len(alertas) == 0:
            entropia_efetiva += 10.0  # Bônus para passphrases longas

        # 3. Verificação de vazamentos via k-Anonymity
        ocorrencias = 0
        if checar_vazamento:
            ocorrencias, aviso_api = cls.verificar_vazamento_k_anonymity(senha)
            if aviso_api:
                alertas.append(aviso_api)
            if ocorrencias > 0:
                entropia_efetiva = 0.0
                alertas.insert(
                    0,
                    "BLOQUEIO CRÍTICO (NIST SP 800-63B): esta senha já foi exposta em "
                    f"{ocorrencias:,} vazamentos de dados.",
                )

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

        return ResultadoEntropia(
            entropia_teorica_bits=entropia_teorica,
            entropia_efetiva_bits=entropia_efetiva,
            tamanho_pool=pool,
            comprimento=comprimento,
            ocorrencias_vazamento=ocorrencias,
            nivel_conformidade=nivel,
            aprovada_usuario_comum=sem_vazamento
            and entropia_efetiva >= cls.MIN_BITS_USUARIO,
            aprovada_conta_privilegiada=sem_vazamento
            and entropia_efetiva >= cls.MIN_BITS_PRIVILEGIADO,
            alertas=alertas,
        )
