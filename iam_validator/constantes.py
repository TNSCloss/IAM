"""Constantes compartilhadas entre todas as interfaces do projeto IAM."""

# Limiares de entropia efetiva (bits)
MIN_BITS_USUARIO = 80.0
MIN_BITS_PRIVILEGIADO = 128.0

# k-Anonymity / Have I Been Pwned
HIBP_API_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "Enterprise-IAM-Validator-NIST-800-63B"

# Caracteres especiais considerados no cálculo do pool
SIMBOLOS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

# Termos previsíveis bloqueados (em produção: integrar Bloom filter / HIBP)
TERMOS_PROIBIDOS = frozenset({
    "senha",
    "password",
    "admin",
    "empresa",
    "mudar",
    "brasil",
    "qwerty",
    "123456",
})

# Vocabulário para passphrases (mesma lista das versões web e desktop)
WORDLIST = [
    "abacaxi", "alicate", "amendoim", "ancora", "aquario", "arvore", "astuto", "avenida",
    "bateria", "bussola", "cacto", "caderno", "camelo", "caneta", "castelo", "cavalo",
    "cebola", "chaleira", "ciclista", "cometa", "correto", "cristal", "deserto", "diamante",
    "eclipse", "elefante", "esmeralda", "espelho", "estrela", "foguete", "floresta", "fonte",
    "girassol", "glaciar", "horizonte", "iceberg", "ilha", "inverno", "jacare", "janela",
    "jardim", "lagarto", "lanterna", "leopardo", "limonada", "luneta", "madeira", "martelo",
    "montanha", "mosaico", "navio", "neblina", "oceano", "orquidea", "palacio", "pantera",
    "parafuso", "passaro", "pedra", "pinguim", "planeta", "prego", "prisma", "relampago",
    "relogio", "rochedo", "safira", "satelite", "semente", "serpente", "silencio", "telescopio",
    "tempestade", "tesouro", "tigre", "torneira", "trator", "trovao", "universo", "vulcao",
]
