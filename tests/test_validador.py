"""Testes do núcleo do validador (sem acesso à rede)."""

import re
import unittest

from iam_validator import GeradorCredenciaisIAM, ValidadorEntropiaIAM


class TestValidadorEntropiaIAM(unittest.TestCase):
    def test_senha_vazia(self):
        res = ValidadorEntropiaIAM.avaliar_credencial("", checar_vazamento=False)
        self.assertEqual(res.nivel_conformidade, "CRÍTICO")
        self.assertFalse(res.aprovada_usuario_comum)

    def test_senha_previsivel(self):
        res = ValidadorEntropiaIAM.avaliar_credencial("senha123", checar_vazamento=False)
        self.assertFalse(res.aprovada_usuario_comum)
        self.assertTrue(any("termo previsível" in a for a in res.alertas))

    def test_passphrase_longa_aprovada(self):
        res = ValidadorEntropiaIAM.avaliar_credencial(
            "cavalo bateria prego correto janela", checar_vazamento=False
        )
        self.assertTrue(res.aprovada_usuario_comum)
        self.assertTrue(res.aprovada_conta_privilegiada)
        self.assertIn("MUITO FORTE", res.nivel_conformidade)

    def test_calculo_pool(self):
        self.assertEqual(ValidadorEntropiaIAM.calcular_pool("abc"), 26)
        self.assertEqual(ValidadorEntropiaIAM.calcular_pool("aA1!"), 26 + 26 + 10 + 33)
        self.assertEqual(ValidadorEntropiaIAM.calcular_pool("a b"), 27)

    def test_para_dict(self):
        res = ValidadorEntropiaIAM.avaliar_credencial("abc", checar_vazamento=False)
        self.assertIsInstance(res.para_dict(), dict)


class TestGeradorCredenciaisIAM(unittest.TestCase):
    def test_senha_contem_todas_classes(self):
        senha = GeradorCredenciaisIAM.gerar_senha_aleatoria(22)
        self.assertEqual(len(senha), 22)
        self.assertIsNotNone(re.search(r"[a-z]", senha))
        self.assertIsNotNone(re.search(r"[A-Z]", senha))
        self.assertIsNotNone(re.search(r"[0-9]", senha))
        self.assertIsNotNone(re.search(r"[^a-zA-Z0-9]", senha))

    def test_passphrase(self):
        frase = GeradorCredenciaisIAM.gerar_passphrase(5)
        self.assertEqual(len(frase.split("-")), 6)


if __name__ == "__main__":
    unittest.main()
