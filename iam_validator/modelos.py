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

    def para_dict(self) -> dict:
        """Retorna o resultado como dicionário (útil para JSON/API)."""
        return asdict(self)
