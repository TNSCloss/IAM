"""Cliente k-Anonymity para a API do Have I Been Pwned.

Apenas os 5 primeiros caracteres do hash SHA-1 são enviados pela rede.
Implementado com a biblioteca padrão (urllib), sem dependências externas.
"""

import hashlib
import http.client
import urllib.error
import urllib.request

from .constantes import HIBP_API_URL, HIBP_TIMEOUT_PADRAO, USER_AGENT


def verificar_vazamento(
    senha: str, timeout: float = HIBP_TIMEOUT_PADRAO
) -> tuple[int, str | None]:
    """Consulta a base HIBP e retorna (ocorrências, aviso_de_erro_opcional).

    Em caso de falha na API, adota fail-open controlado: não bloqueia o
    usuário, mas devolve um aviso para registro em auditoria.
    """
    sha1_hash = hashlib.sha1(senha.encode("utf-8")).hexdigest().upper()
    prefixo, sufixo = sha1_hash[:5], sha1_hash[5:]

    requisicao = urllib.request.Request(
        f"{HIBP_API_URL}{prefixo}",
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )

    try:
        with urllib.request.urlopen(requisicao, timeout=timeout) as resposta:
            corpo = resposta.read().decode("utf-8", errors="replace")

        for linha in corpo.splitlines():
            if ":" not in linha:
                continue
            hash_sufixo, contagem = linha.split(":", 1)
            if hash_sufixo.strip().upper() == sufixo:
                try:
                    return max(int(contagem.strip()), 0), None
                except ValueError:
                    return 0, None

        return 0, None

    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        TimeoutError,
        ValueError,
    ) as exc:
        aviso = f"Aviso: não foi possível consultar a base externa do HIBP ({type(exc).__name__})."
        return 0, aviso
