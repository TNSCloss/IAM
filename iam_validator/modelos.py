"""Modelos de dados compartilhados pelo validador de entropia."""

from dataclasses import asdict, dataclass, field


@dataclass
class ResultadoEntropia:
    """Resultado completo da avaliação de uma credencial."""

    entropia_teorica_bits: float
    entropia_efetiva_bits: float
    tamanho_pool: int
    comprimento: int
    ocorrencias_vazamento: int
    nivel_conformidade: str
    aprovada_usuario_comum: bool
    aprovada_conta_privilegiada: bool
    alertas: list[str] = field(default_factory=list)
    # Campos novos (com padrão para manter compatibilidade com quem já usava
    # o modelo apenas com os campos originais).
    pontuacao: int = 0
    verificacao_hibp: str = "nao_consultada"
    recomendacoes: list[str] = field(default_factory=list)

    def para_dict(self) -> dict:
        """Retorna o resultado como dicionário (útil para JSON/API)."""
        return asdict(self)
