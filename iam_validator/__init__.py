"""Núcleo compartilhado do projeto IAM.

Expõe as classes principais para todas as interfaces (CLI, Desktop GTK4,
Tkinter e Web).
"""

from .gerador import GeradorCredenciaisIAM
from .modelos import ResultadoEntropia
from .validador import ValidadorEntropiaIAM

__all__ = ["GeradorCredenciaisIAM", "ResultadoEntropia", "ValidadorEntropiaIAM"]
__version__ = "1.1.0"
