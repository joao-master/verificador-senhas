"""Testes do verificador e gerador de senhas.

Rode com:
    python -m unittest test_verificador -v
"""

import unittest

from main import analisar_senha, estimar_tempo_quebra, gerar_senha


class TestAnalisarSenha(unittest.TestCase):
    def test_senha_fraca_comum(self):
        resultado = analisar_senha("123456")
        self.assertEqual(resultado["nivel"], "Muito fraca")
        self.assertLess(resultado["pontos"], 30)
        self.assertTrue(resultado["avisos"])

    def test_senha_forte(self):
        resultado = analisar_senha("Tr0p1c@l!S3gur4#2026")
        self.assertIn(resultado["nivel"], ("Forte", "Muito forte"))
        self.assertGreaterEqual(resultado["pontos"], 70)

    def test_senha_curta_recebe_sugestao_de_tamanho(self):
        resultado = analisar_senha("Ab1!")
        self.assertTrue(any("12 caracteres" in s for s in resultado["sugestoes"]))

    def test_entropia_cresce_com_tamanho_e_variedade(self):
        fraca = analisar_senha("aaaa")
        forte = analisar_senha("aB3!xY9@qW2#")
        self.assertGreater(forte["entropia_bits"], fraca["entropia_bits"])


class TestGerarSenha(unittest.TestCase):
    def test_tamanho_pedido(self):
        self.assertEqual(len(gerar_senha(16)), 16)
        self.assertEqual(len(gerar_senha(24)), 24)

    def test_tem_todos_os_tipos_por_padrao(self):
        senha = gerar_senha(16)
        self.assertTrue(any(c.islower() for c in senha))
        self.assertTrue(any(c.isupper() for c in senha))
        self.assertTrue(any(c.isdigit() for c in senha))
        self.assertTrue(any(not c.isalnum() for c in senha))

    def test_sem_simbolos(self):
        senha = gerar_senha(16, simbolos=False)
        self.assertTrue(all(c.isalnum() for c in senha))

    def test_duas_geracoes_sao_diferentes(self):
        self.assertNotEqual(gerar_senha(16), gerar_senha(16))

    def test_tamanho_minimo(self):
        with self.assertRaises(ValueError):
            gerar_senha(3)


class TestTempoQuebra(unittest.TestCase):
    def test_entropia_zero_e_imediato(self):
        self.assertEqual(estimar_tempo_quebra(0), "imediato")

    def test_entropia_alta_e_muito_tempo(self):
        self.assertIn("anos", estimar_tempo_quebra(100))


if __name__ == "__main__":
    unittest.main()
