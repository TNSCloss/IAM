"""Constantes compartilhadas entre todas as interfaces do projeto IAM."""

# Limiares de entropia efetiva (bits)
MIN_BITS_USUARIO = 80.0
MIN_BITS_PRIVILEGIADO = 128.0

# k-Anonymity / Have I Been Pwned
HIBP_API_URL = "https://api.pwnedpasswords.com/range/"
USER_AGENT = "Enterprise-IAM-Validator-NIST-800-63B"
HIBP_TIMEOUT_PADRAO = 3.0

# Caracteres especiais considerados no cálculo do pool
SIMBOLOS = "!@#$%^&*()-_=+[]{}|;:,.<>?"

# Termos previsíveis bloqueados (em produção: integrar Bloom filter / HIBP)
TERMOS_PROIBIDOS = frozenset({
    "senha", "senhas", "password", "passwd", "admin", "administrador",
    "root", "user", "usuario", "login", "empresa", "mudar", "trocar",
    "brasil", "brasil2026", "qwerty", "asdf", "zxcv", "qazwsx",
    "123456", "123456789", "111111", "000000", "abc123", "letmein",
    "welcome", "bemvindo", "iloveyou", "monkey", "dragon", "master",
    "secret", "segredo", "default", "changeme", "teste", "test",
    "biglinux", "manjaro", "archlinux", "linux", "ubuntu", "windows",
})

# Normalização simples de "leetspeak" usada para detectar termos camufados
# (ex.: P@ssw0rd -> password).
LEET_MAP = str.maketrans({
    "@": "a", "4": "a",
    "0": "o",
    "3": "e",
    "1": "i", "!": "i", "|": "i",
    "$": "s", "5": "s",
    "7": "t", "+": "t",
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

# Mensagens de recomendação usadas pelo núcleo e pelas interfaces.
RECOMENDACAO_VAZIA = "Digite uma credencial para avaliar."
