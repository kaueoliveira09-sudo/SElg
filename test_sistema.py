"""Testes automáticos das regras. Rode: python -m unittest discover tests"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as sistema
import banco
import validacoes as v

SENHA = "Senha@123"


class Base(unittest.TestCase):
    def setUp(self):
        self.pasta = tempfile.TemporaryDirectory()
        sistema.app.config.update(TESTING=True, BANCO=os.path.join(self.pasta.name, "teste.db"))
        with sistema.app.app_context():
            banco.criar_tabelas()
        self.web = sistema.app.test_client()

    def tearDown(self):
        self.pasta.cleanup()

    def post(self, url, **dados):
        with self.web.session_transaction() as sessao:
            sessao.setdefault("csrf", "token")
            dados["csrf"] = sessao["csrf"]
        return self.web.post(url, data=dados, follow_redirects=True).get_data(as_text=True)

    def contar(self, tabela):
        with sistema.app.app_context():
            return banco.consultar_um(f"SELECT COUNT(*) FROM {tabela}")[0]

    def entrar(self):
        self.post("/primeiro-acesso", nome="Admin Teste", email="admin@teste.com",
                  senha=SENHA, confirmacao=SENHA)
        return self.post("/", email="admin@teste.com", senha=SENHA)

    def cliente(self, **trocas):
        dados = dict(nome="Maria Silva", cpf="529.982.247-25",
                     email="maria@teste.com", telefone="(11) 91234-5678")
        dados.update(trocas)
        return self.post("/clientes/novo", **dados)


class TesteValidacoes(unittest.TestCase):
    def test_cpf(self):
        for cpf in ("529.982.247-25", "52998224725", "111.444.777-35"):
            self.assertTrue(v.cpf_valido(cpf), cpf)
        for cpf in ("111.111.111-11", "529.982.247-24", "123.456.789-00", "123", "abc52998224725", ""):
            self.assertFalse(v.cpf_valido(cpf), cpf)

    def test_email_telefone_placa(self):
        self.assertTrue(v.email_valido("a.b@dominio.com.br"))
        for email in ("a@b", "a b@c.com", "@c.com", "a..b@c.com", "a@-c.com"):
            self.assertFalse(v.email_valido(email), email)
        self.assertTrue(v.telefone_valido("(11) 3123-4567"))
        for tel in ("123", "(00) 91234-5678", "(11) 81234-5678", "abc11912345678"):
            self.assertFalse(v.telefone_valido(tel), tel)
        self.assertTrue(v.placa_valida("abc-1234"))
        self.assertTrue(v.placa_valida("ABC1D23"))
        self.assertFalse(v.placa_valida("AB12345"))

    def test_senha(self):
        self.assertEqual(v.erros_senha(SENHA), [])
        for senha in ("Ab1", "abcdefg1", "ABCDEFG1", "Abcdefgh"):
            self.assertTrue(v.erros_senha(senha), senha)


class TesteAcesso(Base):
    def test_paginas_bloqueadas(self):
        self.entrar()
        self.post("/sair")
        for url in ("/painel", "/clientes", "/veiculos", "/vagas", "/movimentacoes",
                    "/usuarios", "/clientes/novo"):
            resposta = self.web.get(url)
            self.assertEqual((resposta.status_code, resposta.location), (302, "/"), url)

    def test_login_e_hash(self):
        self.assertIn("Bem-vindo", self.entrar())
        with sistema.app.app_context():
            gravado = banco.consultar_um("SELECT senha_hash FROM usuarios")[0]
        self.assertNotIn(SENHA, gravado)
        self.post("/sair")
        self.assertIn("incorretos", self.post("/", email="admin@teste.com", senha="Errada@123"))

    def test_senha_fraca_e_email_repetido(self):
        self.entrar()
        base = dict(nome="Outro Nome", perfil="operador")
        self.assertIn("Senha fraca", self.post("/usuarios/novo", email="x@teste.com",
                                              senha="123", confirmacao="123", **base))
        self.assertIn("já está cadastrado", self.post("/usuarios/novo", email="ADMIN@teste.com",
                                                      senha=SENHA, confirmacao=SENHA, **base))
        self.assertEqual(self.contar("usuarios"), 1)

    def test_operador_nao_gerencia_usuarios(self):
        self.entrar()
        self.post("/usuarios/novo", nome="Operador Um", email="op@teste.com", perfil="operador",
                  senha=SENHA, confirmacao=SENHA)
        self.post("/sair")
        self.post("/", email="op@teste.com", senha=SENHA)
        self.assertEqual(self.web.get("/usuarios").location, "/painel")

    def test_sem_token_csrf(self):
        self.entrar()
        self.web.post("/vagas/nova", data={"numero": "A01", "tipo": "Carro"})
        self.assertEqual(self.contar("vagas"), 0)


class TesteCriarConta(Base):
    def setUp(self):
        super().setUp()
        self.entrar()
        self.post("/sair")

    def test_cria_conta_e_faz_login(self):
        self.assertIn("Conta criada", self.post("/criar-conta", nome="Joao Pereira", email="joao@teste.com",
                                                senha=SENHA, confirmacao=SENHA, perfil="admin"))
        with sistema.app.app_context():
            linha = banco.consultar_um("SELECT perfil, senha_hash FROM usuarios WHERE email = 'joao@teste.com'")
        self.assertEqual(linha["perfil"], "operador")  # mesmo tentando mandar perfil=admin
        self.assertNotIn(SENHA, linha["senha_hash"])
        self.assertIn("Bem-vindo", self.post("/", email="joao@teste.com", senha=SENHA))

    def test_bloqueios(self):
        base = dict(nome="Joao Pereira", email="novo@teste.com", senha=SENHA, confirmacao=SENHA)
        self.assertIn("já está cadastrado", self.post("/criar-conta", **dict(base, email="ADMIN@teste.com")))
        self.assertIn("Senha fraca", self.post("/criar-conta", **dict(base, senha="123", confirmacao="123")))
        self.assertIn("não confere", self.post("/criar-conta", **dict(base, confirmacao="Outra@123")))
        self.assertIn("e-mail válido", self.post("/criar-conta", **dict(base, email="errado")))
        self.assertIn("nome válido", self.post("/criar-conta", **dict(base, nome="")))
        self.assertEqual(self.contar("usuarios"), 1)

    def test_pagina_publica_e_logado_redireciona(self):
        self.assertEqual(self.web.get("/criar-conta").status_code, 200)
        self.post("/", email="admin@teste.com", senha=SENHA)
        self.assertEqual(self.web.get("/criar-conta").location, "/painel")


class TesteCadastros(Base):
    def setUp(self):
        super().setUp()
        self.entrar()

    def test_campos_vazios_e_invalidos(self):
        self.cliente(nome="", cpf="", email="", telefone="")
        self.cliente(cpf="111.111.111-11")
        self.cliente(email="errado")
        self.cliente(telefone="123")
        self.assertEqual(self.contar("clientes"), 0)

    def test_duplicidade_cliente(self):
        self.assertIn("salvo com sucesso", self.cliente())
        outro = dict(cpf="111.444.777-35", email="joao@teste.com", telefone="(21) 99876-5432")
        casos = [("CPF", dict(outro, cpf="52998224725")),          # mesmo CPF sem pontos
                 ("e-mail", dict(outro, email="MARIA@teste.com")),  # maiúsculas
                 ("telefone", dict(outro, telefone="11912345678"))]
        for nome, dados in casos:
            self.assertIn(f"Este {nome} já está cadastrado", self.cliente(**dados))
        self.assertEqual(self.contar("clientes"), 1)

    def test_editar_e_excluir(self):
        self.cliente()
        resposta = self.post("/clientes/1/editar", nome="Maria Souza", cpf="529.982.247-25",
                             email="maria@teste.com", telefone="(11) 91234-5678")
        self.assertIn("Maria Souza", resposta)
        self.post("/clientes/1/excluir")
        self.assertEqual(self.contar("clientes"), 0)

    def test_unique_no_banco(self):
        self.cliente()
        with sistema.app.app_context():
            for coluna in ("cpf", "email", "telefone"):
                dados = dict(nome="X", cpf="1", email="2", telefone="3")
                dados[coluna] = banco.consultar_um(f"SELECT {coluna} FROM clientes")[0]
                with self.assertRaises(sistema.sqlite3.IntegrityError):
                    sistema.salvar("clientes", dados)

    def test_fluxo_completo(self):
        self.cliente()
        carro = dict(modelo="Gol", cor="Prata", categoria="SUV", cliente_id="1")
        self.post("/veiculos/novo", placa="ABC-1234", **carro)
        self.assertIn("placa já está", self.post("/veiculos/novo", placa="abc1234", **carro))
        self.post("/veiculos/novo", placa="DEF1G23", **carro)
        self.post("/vagas/nova", numero="a01", tipo="Carro")
        self.assertIn("vaga já está", self.post("/vagas/nova", numero="A01", tipo="Carro"))
        self.post("/vagas/nova", numero="A02", tipo="Carro")
        self.post("/vagas/nova", numero="M01", tipo="Moto")

        self.assertIn("é para Moto", self.post("/movimentacoes/entrada", veiculo_id="1", vaga_id="3"))
        self.post("/movimentacoes/entrada", veiculo_id="1", vaga_id="1")
        self.assertIn("já está estacionado",
                      self.post("/movimentacoes/entrada", veiculo_id="1", vaga_id="2"))
        self.assertIn("já está ocupada",
                      self.post("/movimentacoes/entrada", veiculo_id="2", vaga_id="1"))
        self.assertEqual(self.contar("movimentacoes"), 1)
        self.assertIn("salva com sucesso",
                      self.post("/movimentacoes/1/editar", veiculo_id="1", vaga_id="2"))

        self.assertIn("possui veículos", self.post("/clientes/1/excluir"))
        self.assertIn("possui movimentações", self.post("/veiculos/1/excluir"))
        self.assertIn("possui movimentações", self.post("/vagas/2/excluir"))
        self.assertIn("R$ 5,00", self.post("/movimentacoes/1/saida"))
        self.assertIn("já foi registrada", self.post("/movimentacoes/1/saida"))
        self.post("/movimentacoes/1/excluir")
        self.post("/veiculos/1/excluir")
        self.assertEqual((self.contar("movimentacoes"), self.contar("veiculos")), (0, 1))

    def test_telas_abrem(self):
        self.cliente()
        for url in ("/painel", "/usuarios", "/usuarios/novo", "/usuarios/1/editar", "/clientes",
                    "/clientes/novo", "/clientes/1/editar", "/veiculos", "/veiculos/novo",
                    "/vagas", "/vagas/nova", "/movimentacoes", "/movimentacoes/entrada"):
            self.assertEqual(self.web.get(url).status_code, 200, url)

    def test_categorias(self):
        self.cliente()
        base = dict(modelo="Teste", cor="Azul", cliente_id="1")
        self.post("/veiculos/novo", placa="AAA1A11", categoria="Caminhão", **base)
        self.assertEqual(self.contar("veiculos"), 0)
        self.post("/veiculos/novo", placa="AAA1A11", categoria="Esportivo", **base)
        self.post("/veiculos/novo", placa="BBB2B22", categoria="Moto", **base)
        with sistema.app.app_context():
            tipos = [l["tipo"] for l in banco.consultar("SELECT tipo FROM veiculos ORDER BY id")]
        self.assertEqual(tipos, ["Carro", "Moto"])
        self.assertIn("(Esportivo)", self.web.get("/movimentacoes/entrada").get_data(as_text=True))

    def test_vagas_iniciais(self):
        with sistema.app.app_context():
            banco.criar_vagas_iniciais()
            banco.criar_vagas_iniciais()  # chamar de novo não duplica
        self.assertEqual(self.contar("vagas"), 15)

    def test_banco_antigo_ganha_categoria(self):
        with sistema.app.app_context():
            banco.executar("ALTER TABLE veiculos DROP COLUMN categoria")
            banco.criar_tabelas()
            colunas = [c["name"] for c in banco.consultar("PRAGMA table_info(veiculos)")]
        self.assertIn("categoria", colunas)

    def test_preco(self):
        agora = datetime(2026, 1, 1, 10)
        self.assertEqual(sistema.calcular_valor(agora, agora + timedelta(minutes=5), "Carro"), 500)
        self.assertEqual(sistema.calcular_valor(agora, agora + timedelta(hours=1, seconds=1), "Moto"), 600)


if __name__ == "__main__":
    unittest.main()
