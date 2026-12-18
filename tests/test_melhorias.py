"""Testes das melhorias do núcleo, da CLI e dos utilitários da UI GTK4."""

import contextlib
import io
import json
import unittest
from unittest import mock

from iam_validator import GeradorCredenciaisIAM, ValidadorEntropiaIAM
from iam_validator import __main__ as cli
from iam_validator.hibp import verificar_vazamento


class TestDeteccaoMelhorada(unittest.TestCase):
    def test_leet_speaking_detecta_password(self):
        res = ValidadorEntropiaIAM.avaliar_credencial(
            "P@ssw0rd123!", checar_vazamento=False
        )
        self.assertFalse(res.aprovada_usuario_comum)
        self.assertTrue(any("termo previsível" in a for a in res.alertas))
        self.assertTrue(any("sequência" in a for a in res.alertas))

    def test_contexto_penaliza_dado_pessoal(self):
        sem = ValidadorEntropiaIAM.avaliar_credencial(
            "Acmezen#9xK2mQ", checar_vazamento=False
        )
        com = ValidadorEntropiaIAM.avaliar_credencial(
            "Acmezen#9xK2mQ", checar_vazamento=False, contexto="acmezen@exemplo.com"
        )
        self.assertFalse(any("contexto" in a for a in sem.alertas))
        self.assertTrue(any("contexto" in a for a in com.alertas))
        self.assertLess(com.entropia_efetiva_bits, sem.entropia_efetiva_bits)

    def test_sequencia_previsivel(self):
        res = ValidadorEntropiaIAM.avaliar_credencial(
            "abcd#9xK2mQ", checar_vazamento=False
        )
        self.assertTrue(any("sequência previsível" in a for a in res.alertas))

    def test_bloco_repetido(self):
        res = ValidadorEntropiaIAM.avaliar_credencial(
            "xyzwxyzw#9K", checar_vazamento=False
        )
        self.assertTrue(any("bloco de caracteres repetido" in a for a in res.alertas))

    def test_pontuacao_recomendacoes_e_campos_novos(self):
        fraca = ValidadorEntropiaIAM.avaliar_credencial("abc", checar_vazamento=False)
        forte = ValidadorEntropiaIAM.avaliar_credencial(
            "K#9mPx!2vQ@zL$7nR8*wQ4%b", checar_vazamento=False
        )
        self.assertGreaterEqual(fraca.pontuacao, 0)
        self.assertLessEqual(forte.pontuacao, 100)
        self.assertGreater(forte.pontuacao, fraca.pontuacao)
        self.assertTrue(fraca.recomendacoes)
        self.assertTrue(any("Boa" in r for r in forte.recomendacoes))
        self.assertEqual(fraca.verificacao_hibp, "nao_consultada")
        dados = forte.para_dict()
        self.assertIn("pontuacao", dados)
        self.assertIn("recomendacoes", dados)
        self.assertIn("verificacao_hibp", dados)

    def test_limiares_customizados(self):
        frase = "cavalo bateria prego correto janela"
        res = ValidadorEntropiaIAM.avaliar_credencial(
            frase, checar_vazamento=False, min_bits_usuario=300
        )
        self.assertFalse(res.aprovada_usuario_comum)
        self.assertEqual(res.pontuacao, 100)


class TestHibp(unittest.TestCase):
    def test_vazamento_bloqueia_e_zera_entropia(self):
        with mock.patch(
            "iam_validator.hibp.verificar_vazamento", return_value=(42, None)
        ):
            res = ValidadorEntropiaIAM.avaliar_credencial(
                "K#9mPx!2vQ@zL$7nR8*wQ4%b", checar_vazamento=True
            )
        self.assertEqual(res.ocorrencias_vazamento, 42)
        self.assertEqual(res.entropia_efetiva_bits, 0.0)
        self.assertEqual(res.verificacao_hibp, "vazada")
        self.assertEqual(res.pontuacao, 0)
        self.assertIn("BLOQUEIO CRÍTICO", res.alertas[0])
        self.assertFalse(res.aprovada_usuario_comum)

    def test_falha_hibp_fail_open(self):
        with mock.patch(
            "iam_validator.hibp.verificar_vazamento",
            return_value=(0, "Aviso: não foi possível consultar a base externa do HIBP."),
        ):
            res = ValidadorEntropiaIAM.avaliar_credencial(
                "K#9mPx!2vQ@zL$7nR8*wQ4%b", checar_vazamento=True
            )
        self.assertEqual(res.verificacao_hibp, "erro")
        self.assertTrue(res.aprovada_usuario_comum)
        self.assertTrue(any("HIBP" in a for a in res.alertas))
        self.assertTrue(any("HIBP" in r for r in res.recomendacoes))

    def test_hibp_sem_vazamento(self):
        with mock.patch(
            "iam_validator.hibp.verificar_vazamento", return_value=(0, None)
        ):
            res = ValidadorEntropiaIAM.avaliar_credencial("senha", checar_vazamento=True)
        self.assertEqual(res.verificacao_hibp, "ok")

    def test_hibp_parse_case_insensitive_e_erro_de_rede(self):
        import urllib.error

        import hashlib

        sufixo = hashlib.sha1(b"qualquer").hexdigest().upper()[5:]
        corpo = (
            "0123456789ABCDEF0123456789ABCDEF01234:7\r\n"
            f"{sufixo}:2\n"
        )

        class Resposta:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return corpo.encode()

        with mock.patch("urllib.request.urlopen", return_value=Resposta()) as urlopen:
            achou = verificar_vazamento("qualquer")
        self.assertTrue(urlopen.called)
        self.assertEqual(achou[0], 2)
        self.assertIsNone(achou[1])

        with mock.patch(
            "urllib.request.urlopen",
            side_effect=urllib.error.URLError("sem rede"),
        ):
            ocorrencias, aviso = verificar_vazamento("qualquer")
        self.assertEqual(ocorrencias, 0)
        self.assertIsNotNone(aviso)


class TestGeradorMelhorado(unittest.TestCase):
    def test_comprimento_invalido(self):
        with self.assertRaises(ValueError):
            GeradorCredenciaisIAM.gerar_senha_aleatoria(3)

    def test_evitar_ambiguos(self):
        ambiguos = set(GeradorCredenciaisIAM.CARACTERES_AMBIGUOS)
        senha = GeradorCredenciaisIAM.gerar_senha_aleatoria(
            40, evitar_ambiguos=True
        )
        self.assertEqual(len(senha), 40)
        self.assertFalse(ambiguos & set(senha))

    def test_passphrase_opcoes(self):
        with self.assertRaises(ValueError):
            GeradorCredenciaisIAM.gerar_passphrase(0)
        with self.assertRaises(ValueError):
            GeradorCredenciaisIAM.gerar_passphrase(4, separador="x")
        frase = GeradorCredenciaisIAM.gerar_passphrase(4, sufixo_numerico=False)
        self.assertEqual(len(frase.split("-")), 4)
        self.assertTrue(frase[0].isupper())


class TestCLIMelhorada(unittest.TestCase):
    def _rodar(self, argv):
        saida = io.StringIO()
        with contextlib.redirect_stdout(saida):
            codigo = cli.main(argv)
        return codigo, saida.getvalue()

    def test_json_e_falhar_reprovada(self):
        codigo, saida = self._rodar(
            ["P@ssw0rd123!", "--no-hibp", "--json", "--falhar-reprovada"]
        )
        self.assertEqual(codigo, 2)
        dados = json.loads(saida)
        self.assertLess(dados["pontuacao"], 100)
        self.assertFalse(dados["aprovada_usuario_comum"])
        self.assertIn("recomendacoes", dados)

    def test_gerar_senha_json(self):
        codigo, saida = self._rodar(["-g", "24", "--no-hibp", "--json"])
        self.assertEqual(codigo, 0)
        dados = json.loads(saida)
        self.assertEqual(dados["comprimento"], 24)

    def test_contexto_e_ocultar(self):
        codigo, saida = self._rodar(
            ["Acmezen#9xK2mQ", "--no-hibp", "--contexto", "acmezen", "--ocultar"]
        )
        self.assertEqual(codigo, 0)
        self.assertNotIn("Acmezen", saida)
        self.assertIn("contexto", saida)

    def test_gerar_com_tamanho_invalido(self):
        with self.assertRaises(SystemExit) as ctx:
            cli.main(["-g", "2"])
        self.assertEqual(ctx.exception.code, 2)


class TestUtilitariosGTK(unittest.TestCase):
    def test_mascarar_e_classes(self):
        try:
            import gtk_app
        except Exception as exc:  # pragma: no cover
            self.skipTest(f"GTK indisponível: {exc}")
        if getattr(gtk_app, "_ERRO_IMPORT", None) is not None:
            self.skipTest("PyGObject/GTK4 indisponível")
        self.assertEqual(gtk_app.mascarar_credencial(""), "(vazia)")
        self.assertEqual(gtk_app.mascarar_credencial("abc"), "***")
        mascarada = gtk_app.mascarar_credencial("K#9mPx!2vQ@zL$7nR8*wQ4%b")
        self.assertNotIn("Px!2vQ", mascarada)
        self.assertIn("…", mascarada)

        fraca = ValidadorEntropiaIAM.avaliar_credencial("abc", checar_vazamento=False)
        forte = ValidadorEntropiaIAM.avaliar_credencial(
            "K#9mPx!2vQ@zL$7nR8*wQ4%b", checar_vazamento=False
        )
        self.assertEqual(gtk_app.classe_para_resultado(fraca), "critica")
        self.assertEqual(gtk_app.classe_para_resultado(forte), "muito-forte")


if __name__ == "__main__":
    unittest.main()
