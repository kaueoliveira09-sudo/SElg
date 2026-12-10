# Códigos do Sistema de Estacionamento

Salve cada bloco com o nome do título, dentro da pasta `estacionamento` (`templates/`, `static/` e `tests/` são subpastas).

## app.py

```python
"""Sistema de Estacionamento - rotas e regras de negócio."""
import math
import os
import secrets
import sqlite3
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import banco
import validacoes as v

PRECO_HORA = {"Carro": 500, "Moto": 300}  # valores em centavos
FORMATO_DATA = "%Y-%m-%d %H:%M:%S"


def ler_chave_secreta():
    """Cria (na primeira vez) a chave que assina o cookie de sessão."""
    arquivo = Path(__file__).parent / "chave_secreta.txt"
    if not arquivo.exists():
        arquivo.write_text(secrets.token_hex(32))
    return arquivo.read_text().strip()


app = Flask(__name__)
app.config.update(
    BANCO=os.path.join(app.root_path, "estacionamento.db"),
    SECRET_KEY=ler_chave_secreta(),
    SESSION_COOKIE_SAMESITE="Lax",
)
app.teardown_appcontext(banco.fechar)


# ---------------------------------------------------------------- Segurança
@app.before_request
def antes_de_cada_requisicao():
    # 1) Proteção CSRF: todo formulário precisa enviar o token da sessão
    if request.method == "POST":
        token = session.get("csrf")
        if not token or not secrets.compare_digest(token.encode(), request.form.get("csrf", "").encode()):
            flash("Sua sessão expirou. Tente novamente.", "erro")
            return redirect(url_for("login"))
    # 2) Carrega o usuário logado (se ele ainda existir no banco)
    g.usuario = None
    if "usuario_id" in session:
        g.usuario = banco.consultar_um("SELECT * FROM usuarios WHERE id = ?", (session["usuario_id"],))


def token_csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def login_obrigatorio(rota):
    """Bloqueia a página para quem não fez login."""
    @wraps(rota)
    def protegida(*args, **kwargs):
        if g.usuario is None:
            flash("Faça login para acessar o sistema.", "erro")
            return redirect(url_for("login"))
        return rota(*args, **kwargs)
    return protegida


def somente_admin(rota):
    @wraps(rota)
    @login_obrigatorio
    def protegida(*args, **kwargs):
        if g.usuario["perfil"] != "admin":
            flash("Apenas o administrador acessa o módulo de usuários.", "erro")
            return redirect(url_for("painel"))
        return rota(*args, **kwargs)
    return protegida


# ---------------------------------------------------------------- Auxiliares
@app.template_filter("cpf")
def formatar_cpf(c):
    return f"{c[:3]}.{c[3:6]}.{c[6:9]}-{c[9:]}"


@app.template_filter("telefone")
def formatar_telefone(t):
    return f"({t[:2]}) {t[2:-4]}-{t[-4:]}"


@app.template_filter("data")
def formatar_data(d):
    return datetime.strptime(d, FORMATO_DATA).strftime("%d/%m/%Y %H:%M") if d else "—"


@app.template_filter("dinheiro")
def formatar_dinheiro(centavos):
    if centavos is None:
        return "—"
    return f"R$ {centavos / 100:.2f}".replace(".", ",")


app.jinja_env.globals.update(token_csrf=token_csrf, precos=PRECO_HORA, categorias=v.CATEGORIAS)


def campo(nome):
    """Lê um campo do formulário sem espaços sobrando."""
    return " ".join(request.form.get(nome, "").split())


def buscar_ou_404(tabela, registro_id):
    # 'tabela' vem sempre do próprio código, nunca do usuário
    registro = banco.consultar_um(f"SELECT * FROM {tabela} WHERE id = ?", (registro_id,))
    if registro is None:
        abort(404)
    return registro


def ja_existe(tabela, coluna, valor, ignorar_id=None):
    """Verifica duplicidade. Na edição, ignora o próprio registro."""
    sql = f"SELECT 1 FROM {tabela} WHERE {coluna} = ? AND id IS NOT ?"
    return banco.consultar_um(sql, (valor, ignorar_id)) is not None


TABELAS_COM_DATA = ("usuarios", "clientes", "veiculos", "vagas")


def salvar(tabela, dados, registro_id=None):
    """INSERT (registro novo) ou UPDATE (edição). Grava a data da operação."""
    if tabela in TABELAS_COM_DATA:
        agora = datetime.now().strftime(FORMATO_DATA)
        dados = dict(dados, **({"criado_em": agora} if registro_id is None else {"atualizado_em": agora}))
    colunas = list(dados)
    valores = list(dados.values())
    if registro_id is None:
        marcas = ", ".join("?" for _ in colunas)
        banco.executar(f"INSERT INTO {tabela} ({', '.join(colunas)}) VALUES ({marcas})", valores)
    else:
        trocas = ", ".join(f"{c} = ?" for c in colunas)
        banco.executar(f"UPDATE {tabela} SET {trocas} WHERE id = ?", valores + [registro_id])


def tentar_salvar(tabela, dados, erros, registro_id=None):
    """Grava somente se não houver erros. Devolve True se gravou."""
    if not erros:
        try:
            salvar(tabela, dados, registro_id)
            return True
        except sqlite3.IntegrityError:  # segunda barreira: o UNIQUE do banco
            erros.append("O banco recusou a gravação: há um dado duplicado ou inválido.")
    for erro in erros:
        flash(erro, "erro")
    return False


def excluir_registro(tabela, registro_id, mensagem_vinculo):
    buscar_ou_404(tabela, registro_id)
    try:
        banco.executar(f"DELETE FROM {tabela} WHERE id = ?", (registro_id,))
        flash("Registro excluído com sucesso.", "sucesso")
    except sqlite3.IntegrityError:  # chave estrangeira impede a exclusão
        flash(mensagem_vinculo, "erro")


# ---------------------------------------------------------------- Autenticação
def ha_usuarios():
    return banco.consultar_um("SELECT 1 FROM usuarios") is not None


@app.route("/", methods=["GET", "POST"])
def login():
    if not ha_usuarios():
        return redirect(url_for("primeiro_acesso"))
    if g.usuario:
        return redirect(url_for("painel"))
    email = ""
    if request.method == "POST":
        email = campo("email").lower()
        senha = request.form.get("senha", "")
        usuario = banco.consultar_um("SELECT * FROM usuarios WHERE email = ?", (email,))
        if not email or not senha:
            flash("Preencha o e-mail e a senha.", "erro")
        elif usuario and check_password_hash(usuario["senha_hash"], senha):
            session.clear()
            session["usuario_id"] = usuario["id"]
            flash(f"Bem-vindo(a), {usuario['nome']}!", "sucesso")
            return redirect(url_for("painel"))
        else:
            flash("E-mail ou senha incorretos.", "erro")
    return render_template("login.html", email=email)


@app.route("/primeiro-acesso", methods=["GET", "POST"])
def primeiro_acesso():
    """Cria o primeiro administrador. Fecha depois que ele existe."""
    if ha_usuarios():
        return redirect(url_for("login"))
    dados = {}
    if request.method == "POST":
        dados, erros = ler_usuario(perfil="admin")
        if tentar_salvar("usuarios", dados, erros):
            flash("Administrador criado. Faça o login.", "sucesso")
            return redirect(url_for("login"))
    return render_template("usuario_form.html", dados=dados, novo=True, primeiro=True)


@app.route("/criar-conta", methods=["GET", "POST"])
def criar_conta():
    """Cadastro aberto: quem se cadastra aqui sempre vira 'operador'."""
    if not ha_usuarios():
        return redirect(url_for("primeiro_acesso"))
    if g.usuario:
        return redirect(url_for("painel"))
    dados = {}
    if request.method == "POST":
        dados, erros = ler_usuario(perfil="operador")  # perfil forçado: ninguém se cria admin
        if tentar_salvar("usuarios", dados, erros):
            flash("Conta criada com sucesso! Faça o login.", "sucesso")
            return redirect(url_for("login"))
    return render_template("criar_conta.html", dados=dados)


@app.post("/sair")
def sair():
    session.clear()
    flash("Você saiu do sistema.", "sucesso")
    return redirect(url_for("login"))


@app.route("/painel")
@login_obrigatorio
def painel():
    totais = banco.consultar_um("""
        SELECT (SELECT COUNT(*) FROM clientes) AS clientes,
               (SELECT COUNT(*) FROM veiculos) AS veiculos,
               (SELECT COUNT(*) FROM vagas) AS vagas,
               (SELECT COUNT(*) FROM movimentacoes WHERE saida IS NULL) AS ocupadas""")
    return render_template("painel.html", totais=totais, vagas=listar_vagas())


# ---------------------------------------------------------------- Módulo: Usuários
def ler_usuario(usuario_id=None, perfil=None):
    """Lê e valida o formulário de usuário. Devolve (dados, erros)."""
    dados = {"nome": campo("nome"), "email": campo("email").lower(),
             "perfil": perfil or campo("perfil")}
    senha = request.form.get("senha", "")
    erros = []
    if not v.nome_valido(dados["nome"]):
        erros.append("Informe um nome válido (mínimo de 3 letras, sem números).")
    if not v.email_valido(dados["email"]):
        erros.append("Informe um e-mail válido.")
    elif ja_existe("usuarios", "email", dados["email"], usuario_id):
        erros.append("Este e-mail já está cadastrado.")
    if dados["perfil"] not in ("admin", "operador"):
        erros.append("Escolha o perfil.")
    # Na edição, senha em branco significa "manter a atual"
    if usuario_id is None or senha:
        faltas = v.erros_senha(senha)
        if faltas:
            erros.append("Senha fraca. Ela precisa ter: " + ", ".join(faltas) + ".")
        elif senha != request.form.get("confirmacao", ""):
            erros.append("A confirmação da senha não confere.")
        else:
            dados["senha_hash"] = generate_password_hash(senha)  # nunca texto puro
    return dados, erros


@app.route("/usuarios")
@somente_admin
def usuarios():
    busca = request.args.get("busca", "").strip()
    lista = banco.consultar(
        "SELECT * FROM usuarios WHERE nome LIKE ? OR email LIKE ? ORDER BY nome",
        (f"%{busca}%", f"%{busca}%"))
    return render_template("usuarios.html", lista=lista, busca=busca)


@app.route("/usuarios/novo", methods=["GET", "POST"])
@app.route("/usuarios/<int:registro_id>/editar", methods=["GET", "POST"])
@somente_admin
def usuario_form(registro_id=None):
    dados = dict(buscar_ou_404("usuarios", registro_id)) if registro_id else {}
    if request.method == "POST":
        dados, erros = ler_usuario(registro_id)
        if registro_id == g.usuario["id"] and dados["perfil"] != "admin":
            erros.append("Você não pode remover o seu próprio perfil de administrador.")
        if tentar_salvar("usuarios", dados, erros, registro_id):
            flash("Usuário salvo com sucesso.", "sucesso")
            return redirect(url_for("usuarios"))
    return render_template("usuario_form.html", dados=dados, novo=registro_id is None, primeiro=False)


@app.post("/usuarios/<int:registro_id>/excluir")
@somente_admin
def usuario_excluir(registro_id):
    if registro_id == g.usuario["id"]:
        flash("Você não pode excluir o próprio usuário.", "erro")
    else:
        excluir_registro("usuarios", registro_id, "Não foi possível excluir o usuário.")
    return redirect(url_for("usuarios"))


# ---------------------------------------------------------------- Módulo: Clientes
def ler_cliente(cliente_id=None):
    nome, cpf = campo("nome"), campo("cpf")
    email, telefone = campo("email").lower(), campo("telefone")
    dados = {"nome": nome, "cpf": cpf, "email": email, "telefone": telefone}
    erros = []
    if not v.nome_valido(nome):
        erros.append("Informe um nome válido (mínimo de 3 letras, sem números).")

    if not v.cpf_valido(cpf):
        erros.append("CPF inválido.")
    else:
        dados["cpf"] = v.so_numeros(cpf)  # grava só números: evita duplicar com/sem pontos
        if ja_existe("clientes", "cpf", dados["cpf"], cliente_id):
            erros.append("Este CPF já está cadastrado.")

    if not v.email_valido(email):
        erros.append("Informe um e-mail válido.")
    elif ja_existe("clientes", "email", email, cliente_id):
        erros.append("Este e-mail já está cadastrado.")

    if not v.telefone_valido(telefone):
        erros.append("Informe um telefone válido com DDD.")
    else:
        dados["telefone"] = v.so_numeros(telefone)
        if ja_existe("clientes", "telefone", dados["telefone"], cliente_id):
            erros.append("Este telefone já está cadastrado.")
    return dados, erros


@app.route("/clientes")
@login_obrigatorio
def clientes():
    busca = request.args.get("busca", "").strip()
    numeros = v.so_numeros(busca) or busca
    lista = banco.consultar(
        "SELECT * FROM clientes WHERE nome LIKE ? OR email LIKE ? OR cpf LIKE ? ORDER BY nome",
        (f"%{busca}%", f"%{busca}%", f"%{numeros}%"))
    return render_template("clientes.html", lista=lista, busca=busca)


@app.route("/clientes/novo", methods=["GET", "POST"])
@app.route("/clientes/<int:registro_id>/editar", methods=["GET", "POST"])
@login_obrigatorio
def cliente_form(registro_id=None):
    dados = {}
    if registro_id:
        dados = dict(buscar_ou_404("clientes", registro_id))
        dados["cpf"] = formatar_cpf(dados["cpf"])
        dados["telefone"] = formatar_telefone(dados["telefone"])
    if request.method == "POST":
        dados, erros = ler_cliente(registro_id)
        if tentar_salvar("clientes", dados, erros, registro_id):
            flash("Cliente salvo com sucesso.", "sucesso")
            return redirect(url_for("clientes"))
        dados = {nome: campo(nome) for nome in ("nome", "cpf", "email", "telefone")}
    return render_template("cliente_form.html", dados=dados, novo=registro_id is None)


@app.post("/clientes/<int:registro_id>/excluir")
@login_obrigatorio
def cliente_excluir(registro_id):
    excluir_registro("clientes", registro_id,
                     "Este cliente possui veículos. Exclua os veículos primeiro.")
    return redirect(url_for("clientes"))


# ---------------------------------------------------------------- Módulo: Veículos
def ler_veiculo(veiculo_id=None):
    dados = {"placa": v.normalizar_placa(campo("placa")), "modelo": campo("modelo"),
             "cor": campo("cor"), "categoria": campo("categoria"), "cliente_id": campo("cliente_id")}
    # A categoria define o tipo de vaga: só "Moto" usa vaga de moto
    dados["tipo"] = "Moto" if dados["categoria"] == "Moto" else "Carro"
    erros = []
    if not v.placa_valida(dados["placa"]):
        erros.append("Placa inválida. Use ABC-1234 ou ABC1D23.")
    elif ja_existe("veiculos", "placa", dados["placa"], veiculo_id):
        erros.append("Esta placa já está cadastrada.")
    if not 2 <= len(dados["modelo"]) <= 50:
        erros.append("Informe o modelo (2 a 50 caracteres).")
    if not 3 <= len(dados["cor"]) <= 30:
        erros.append("Informe a cor (3 a 30 caracteres).")
    if dados["categoria"] not in v.CATEGORIAS:
        erros.append("Escolha a categoria do veículo.")
    if not banco.consultar_um("SELECT 1 FROM clientes WHERE id = ?", (dados["cliente_id"],)):
        erros.append("Escolha um cliente cadastrado.")
    if veiculo_id and banco.consultar_um(
            """SELECT 1 FROM movimentacoes m JOIN veiculos c ON c.id = m.veiculo_id
               WHERE m.veiculo_id = ? AND m.saida IS NULL AND c.tipo <> ?""",
            (veiculo_id, dados["tipo"])):
        erros.append("Não é possível mudar o tipo de um veículo estacionado.")
    return dados, erros


@app.route("/veiculos")
@login_obrigatorio
def veiculos():
    busca = request.args.get("busca", "").strip()
    lista = banco.consultar(
        """SELECT veiculos.*, clientes.nome AS dono FROM veiculos
           JOIN clientes ON clientes.id = veiculos.cliente_id
           WHERE placa LIKE ? OR modelo LIKE ? OR clientes.nome LIKE ? ORDER BY placa""",
        (f"%{v.normalizar_placa(busca)}%", f"%{busca}%", f"%{busca}%"))
    return render_template("veiculos.html", lista=lista, busca=busca)


@app.route("/veiculos/novo", methods=["GET", "POST"])
@app.route("/veiculos/<int:registro_id>/editar", methods=["GET", "POST"])
@login_obrigatorio
def veiculo_form(registro_id=None):
    dados = dict(buscar_ou_404("veiculos", registro_id)) if registro_id else {}
    if request.method == "POST":
        dados, erros = ler_veiculo(registro_id)
        if tentar_salvar("veiculos", dados, erros, registro_id):
            flash("Veículo salvo com sucesso.", "sucesso")
            return redirect(url_for("veiculos"))
    donos = banco.consultar("SELECT * FROM clientes ORDER BY nome")
    return render_template("veiculo_form.html", dados=dados, donos=donos, novo=registro_id is None)


@app.post("/veiculos/<int:registro_id>/excluir")
@login_obrigatorio
def veiculo_excluir(registro_id):
    excluir_registro("veiculos", registro_id,
                     "Este veículo possui movimentações. Exclua as movimentações primeiro.")
    return redirect(url_for("veiculos"))


# ---------------------------------------------------------------- Módulo: Vagas
def listar_vagas():
    """A situação (livre/ocupada) é calculada pelas movimentações em aberto."""
    return banco.consultar(
        """SELECT vagas.*, veiculos.placa AS placa FROM vagas
           LEFT JOIN movimentacoes m ON m.vaga_id = vagas.id AND m.saida IS NULL
           LEFT JOIN veiculos ON veiculos.id = m.veiculo_id
           ORDER BY vagas.numero""")


def ler_vaga(vaga_id=None):
    dados = {"numero": campo("numero").upper(), "tipo": campo("tipo")}
    erros = []
    if not v.numero_vaga_valido(dados["numero"]):
        erros.append("Número da vaga inválido (até 5 letras ou números, ex.: A01).")
    elif ja_existe("vagas", "numero", dados["numero"], vaga_id):
        erros.append("Esta vaga já está cadastrada.")
    if dados["tipo"] not in v.TIPOS:
        erros.append("Escolha o tipo da vaga.")
    if vaga_id and banco.consultar_um(
            """SELECT 1 FROM movimentacoes m JOIN vagas a ON a.id = m.vaga_id
               WHERE m.vaga_id = ? AND m.saida IS NULL AND a.tipo <> ?""",
            (vaga_id, dados["tipo"])):
        erros.append("Não é possível mudar o tipo de uma vaga ocupada.")
    return dados, erros


@app.route("/vagas")
@login_obrigatorio
def vagas():
    busca = request.args.get("busca", "").strip().upper()
    lista = [vaga for vaga in listar_vagas() if busca in vaga["numero"]]
    return render_template("vagas.html", lista=lista, busca=busca)


@app.route("/vagas/nova", methods=["GET", "POST"])
@app.route("/vagas/<int:registro_id>/editar", methods=["GET", "POST"])
@login_obrigatorio
def vaga_form(registro_id=None):
    dados = dict(buscar_ou_404("vagas", registro_id)) if registro_id else {}
    if request.method == "POST":
        dados, erros = ler_vaga(registro_id)
        if tentar_salvar("vagas", dados, erros, registro_id):
            flash("Vaga salva com sucesso.", "sucesso")
            return redirect(url_for("vagas"))
    return render_template("vaga_form.html", dados=dados, novo=registro_id is None)


@app.post("/vagas/<int:registro_id>/excluir")
@login_obrigatorio
def vaga_excluir(registro_id):
    excluir_registro("vagas", registro_id,
                     "Esta vaga possui movimentações. Exclua as movimentações primeiro.")
    return redirect(url_for("vagas"))


# ---------------------------------------------------------------- Módulo: Movimentações
def calcular_valor(entrada, saida, tipo):
    """Cobra por hora iniciada, no mínimo 1 hora."""
    segundos = (saida - entrada).total_seconds()
    horas = max(1, math.ceil(segundos / 3600))
    return horas * PRECO_HORA[tipo]


def ler_movimentacao(mov_id=None):
    dados = {"veiculo_id": campo("veiculo_id"), "vaga_id": campo("vaga_id")}
    veiculo = banco.consultar_um("SELECT * FROM veiculos WHERE id = ?", (dados["veiculo_id"],))
    vaga = banco.consultar_um("SELECT * FROM vagas WHERE id = ?", (dados["vaga_id"],))
    erros = []
    if veiculo is None:
        erros.append("Escolha um veículo cadastrado.")
    if vaga is None:
        erros.append("Escolha uma vaga cadastrada.")
    if erros:
        return dados, erros
    sql = "SELECT 1 FROM movimentacoes WHERE saida IS NULL AND {} = ? AND id IS NOT ?"
    if banco.consultar_um(sql.format("veiculo_id"), (veiculo["id"], mov_id)):
        erros.append("Este veículo já está estacionado.")
    if banco.consultar_um(sql.format("vaga_id"), (vaga["id"], mov_id)):
        erros.append("Esta vaga já está ocupada.")
    if veiculo["tipo"] != vaga["tipo"]:
        erros.append(f"A vaga {vaga['numero']} é para {vaga['tipo']}, e o veículo é {veiculo['tipo']}.")
    return dados, erros


@app.route("/movimentacoes")
@login_obrigatorio
def movimentacoes():
    busca = request.args.get("busca", "").strip()
    lista = banco.consultar(
        """SELECT m.*, veiculos.placa, vagas.numero FROM movimentacoes m
           JOIN veiculos ON veiculos.id = m.veiculo_id
           JOIN vagas ON vagas.id = m.vaga_id
           WHERE veiculos.placa LIKE ? OR vagas.numero LIKE ?
           ORDER BY m.saida IS NOT NULL, m.id DESC""",
        (f"%{v.normalizar_placa(busca)}%", f"%{busca.upper()}%"))
    return render_template("movimentacoes.html", lista=lista, busca=busca)


@app.route("/movimentacoes/entrada", methods=["GET", "POST"])
@app.route("/movimentacoes/<int:registro_id>/editar", methods=["GET", "POST"])
@login_obrigatorio
def movimentacao_form(registro_id=None):
    dados = {}
    if registro_id:
        dados = dict(buscar_ou_404("movimentacoes", registro_id))
        if dados["saida"]:
            flash("Movimentação encerrada não pode ser editada.", "erro")
            return redirect(url_for("movimentacoes"))
    if request.method == "POST":
        dados, erros = ler_movimentacao(registro_id)
        if registro_id is None:
            dados["entrada"] = datetime.now().strftime(FORMATO_DATA)
        if tentar_salvar("movimentacoes", dados, erros, registro_id):
            flash("Movimentação salva com sucesso.", "sucesso")
            return redirect(url_for("movimentacoes"))
    return render_template(
        "movimentacao_form.html", dados=dados, novo=registro_id is None,
        lista_veiculos=banco.consultar("SELECT * FROM veiculos ORDER BY placa"),
        lista_vagas=listar_vagas())


@app.post("/movimentacoes/<int:registro_id>/saida")
@login_obrigatorio
def registrar_saida(registro_id):
    mov = buscar_ou_404("movimentacoes", registro_id)
    if mov["saida"]:
        flash("A saída deste veículo já foi registrada.", "erro")
    else:
        veiculo = buscar_ou_404("veiculos", mov["veiculo_id"])
        agora = datetime.now()
        valor = calcular_valor(datetime.strptime(mov["entrada"], FORMATO_DATA), agora, veiculo["tipo"])
        salvar("movimentacoes",
               {"saida": agora.strftime(FORMATO_DATA), "valor_centavos": valor}, registro_id)
        flash(f"Saída registrada. Valor a pagar: {formatar_dinheiro(valor)}.", "sucesso")
    return redirect(url_for("movimentacoes"))


@app.post("/movimentacoes/<int:registro_id>/excluir")
@login_obrigatorio
def movimentacao_excluir(registro_id):
    excluir_registro("movimentacoes", registro_id, "Não foi possível excluir a movimentação.")
    return redirect(url_for("movimentacoes"))


@app.errorhandler(404)
def nao_encontrado(erro):
    flash("Página ou registro não encontrado.", "erro")
    return redirect(url_for("login"))


with app.app_context():
    banco.criar_tabelas()
    banco.criar_vagas_iniciais()


if __name__ == "__main__":
    app.run()
```

## banco.py

```python
"""Conexão com o banco de dados SQLite."""
import sqlite3
from pathlib import Path

from flask import current_app, g

PASTA = Path(__file__).parent


def conectar():
    """Abre uma conexão por requisição e a reaproveita."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["BANCO"])
        g.db.row_factory = sqlite3.Row            # permite usar linha["nome"]
        g.db.execute("PRAGMA foreign_keys = ON")  # liga as chaves estrangeiras
    return g.db


def fechar(erro=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def consultar(sql, parametros=()):
    """SELECT que devolve várias linhas."""
    return conectar().execute(sql, parametros).fetchall()


def consultar_um(sql, parametros=()):
    """SELECT que devolve uma linha (ou None)."""
    return conectar().execute(sql, parametros).fetchone()


def executar(sql, parametros=()):
    """INSERT, UPDATE ou DELETE. Os '?' protegem contra SQL Injection."""
    db = conectar()
    with db:  # faz commit se der certo e rollback se der erro
        return db.execute(sql, parametros)


def criar_tabelas():
    db = conectar()
    db.executescript((PASTA / "schema.sql").read_text(encoding="utf-8"))
    # Bancos criados em versões antigas ganham as colunas novas sem perder os dados
    novas = [("veiculos", "categoria", "TEXT NOT NULL DEFAULT ''")]
    novas += [(t, c, "TEXT") for t in ("usuarios", "clientes", "veiculos", "vagas")
              for c in ("criado_em", "atualizado_em")]
    for tabela, coluna, definicao in novas:
        existentes = [c["name"] for c in db.execute(f"PRAGMA table_info({tabela})")]
        if coluna not in existentes:
            executar(f"ALTER TABLE {tabela} ADD COLUMN {coluna} {definicao}")


def criar_vagas_iniciais():
    """Se não houver nenhuma vaga, cria A01 a A10 (carro) e M01 a M05 (moto)."""
    if consultar_um("SELECT 1 FROM vagas"):
        return
    vagas = [(f"A{n:02}", "Carro") for n in range(1, 11)]
    vagas += [(f"M{n:02}", "Moto") for n in range(1, 6)]
    db = conectar()
    with db:
        db.executemany("INSERT INTO vagas (numero, tipo) VALUES (?, ?)", vagas)
```

## validacoes.py

```python
"""Validações do back-end. Todas rodam ANTES de gravar no banco."""
import re

TIPOS = ("Carro", "Moto")  # tipos de vaga
CATEGORIAS = ("Hatch", "Sedan", "SUV", "Esportivo", "Picape", "Moto")


def so_numeros(texto):
    return re.sub(r"[^0-9]", "", texto)


def cpf_valido(cpf):
    """Confere os dois dígitos verificadores do CPF."""
    if not re.fullmatch(r"[0-9]{11}|[0-9]{3}\.[0-9]{3}\.[0-9]{3}-[0-9]{2}", cpf):
        return False
    numeros = so_numeros(cpf)
    if numeros == numeros[0] * 11:  # 111.111.111-11 etc.
        return False
    for posicao in (9, 10):  # calcula o 1º e depois o 2º dígito
        soma = sum(int(numeros[i]) * (posicao + 1 - i) for i in range(posicao))
        digito = (soma * 10) % 11 % 10
        if digito != int(numeros[posicao]):
            return False
    return True


def email_valido(email):
    if len(email) > 254 or ".." in email:
        return False
    padrao = r"[A-Za-z0-9_%+\-]+(\.[A-Za-z0-9_%+\-]+)*@([A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}"
    return re.fullmatch(padrao, email) is not None


def telefone_valido(telefone):
    """Aceita (11) 91234-5678 (celular) ou (11) 3123-4567 (fixo)."""
    if not re.fullmatch(r"\(?[0-9]{2}\)? ?[0-9]{4,5}-?[0-9]{4}", telefone):
        return False
    # DDD sem zero; celular começa com 9; fixo começa de 2 a 5
    return re.fullmatch(r"[1-9][1-9](9[0-9]{8}|[2-5][0-9]{7})", so_numeros(telefone)) is not None


def nome_valido(nome):
    """De 3 a 100 caracteres: letras, espaços, apóstrofo, ponto e hífen."""
    return 3 <= len(nome) <= 100 and all(c.isalpha() or c in " '.-" for c in nome) \
        and sum(c.isalpha() for c in nome) >= 3


def erros_senha(senha):
    """Devolve a lista do que falta para a senha ser forte."""
    faltas = []
    if len(senha) < 8:
        faltas.append("no mínimo 8 caracteres")
    if not any(c.isupper() for c in senha):
        faltas.append("uma letra maiúscula")
    if not any(c.islower() for c in senha):
        faltas.append("uma letra minúscula")
    if not any(not c.isalpha() and not c.isspace() for c in senha):
        faltas.append("um número ou símbolo")
    if len(senha) > 128:
        faltas.append("no máximo 128 caracteres")
    return faltas


def normalizar_placa(placa):
    return placa.upper().replace("-", "").replace(" ", "")


def placa_valida(placa):
    """Padrão antigo (ABC1234) ou Mercosul (ABC1D23)."""
    return re.fullmatch(r"[A-Z]{3}[0-9][A-Z0-9][0-9]{2}", normalizar_placa(placa)) is not None


def numero_vaga_valido(numero):
    return re.fullmatch(r"[A-Z0-9]{1,5}", numero.upper()) is not None
```

## schema.sql

```sql
-- Estrutura do banco de dados (SQLite)

CREATE TABLE IF NOT EXISTS usuarios (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    nome        TEXT NOT NULL,
    email       TEXT NOT NULL UNIQUE,
    senha_hash  TEXT NOT NULL,
    perfil      TEXT NOT NULL CHECK (perfil IN ('admin', 'operador')),
    criado_em      TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    atualizado_em  TEXT
);

CREATE TABLE IF NOT EXISTS clientes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    nome      TEXT NOT NULL,
    cpf       TEXT NOT NULL UNIQUE,
    email     TEXT NOT NULL UNIQUE,
    telefone  TEXT NOT NULL UNIQUE,
    criado_em      TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    atualizado_em  TEXT
);

CREATE TABLE IF NOT EXISTS veiculos (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    placa       TEXT NOT NULL UNIQUE,
    modelo      TEXT NOT NULL,
    cor         TEXT NOT NULL,
    tipo        TEXT NOT NULL CHECK (tipo IN ('Carro', 'Moto')),
    categoria   TEXT NOT NULL DEFAULT '',
    cliente_id  INTEGER NOT NULL REFERENCES clientes (id) ON DELETE RESTRICT,
    criado_em      TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    atualizado_em  TEXT
);

CREATE TABLE IF NOT EXISTS vagas (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    numero  TEXT NOT NULL UNIQUE,
    tipo    TEXT NOT NULL CHECK (tipo IN ('Carro', 'Moto')),
    criado_em      TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    atualizado_em  TEXT
);

CREATE TABLE IF NOT EXISTS movimentacoes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    veiculo_id      INTEGER NOT NULL REFERENCES veiculos (id) ON DELETE RESTRICT,
    vaga_id         INTEGER NOT NULL REFERENCES vagas (id) ON DELETE RESTRICT,
    entrada         TEXT NOT NULL,
    saida           TEXT,             -- vazio enquanto o veículo está estacionado
    valor_centavos  INTEGER           -- calculado na saída
);

-- Um veículo só pode ter UMA movimentação em aberto
CREATE UNIQUE INDEX IF NOT EXISTS uq_veiculo_aberto
    ON movimentacoes (veiculo_id) WHERE saida IS NULL;

-- Uma vaga só pode ter UM veículo por vez
CREATE UNIQUE INDEX IF NOT EXISTS uq_vaga_aberta
    ON movimentacoes (vaga_id) WHERE saida IS NULL;
```

## requirements.txt

```
flask>=3.0
```

## templates/base.html

```html
<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{% block titulo %}Estacionamento{% endblock %}</title>
  <link rel="icon" href="data:,">
  <link rel="stylesheet" href="{{ url_for('static', filename='estilo.css') }}">
</head>
<body>
  {% if g.usuario %}
  <header>
    <strong>🅿️ Estacionamento</strong>
    <nav>
      <a href="{{ url_for('painel') }}">Painel</a>
      <a href="{{ url_for('movimentacoes') }}">Movimentações</a>
      <a href="{{ url_for('clientes') }}">Clientes</a>
      <a href="{{ url_for('veiculos') }}">Veículos</a>
      <a href="{{ url_for('vagas') }}">Vagas</a>
      {% if g.usuario['perfil'] == 'admin' %}<a href="{{ url_for('usuarios') }}">Usuários</a>{% endif %}
    </nav>
    <form method="post" action="{{ url_for('sair') }}">
      <input type="hidden" name="csrf" value="{{ token_csrf() }}">
      <span>{{ g.usuario['nome'] }}</span>
      <button class="secundario">Sair</button>
    </form>
  </header>
  {% endif %}
  <main>
    {% for categoria, mensagem in get_flashed_messages(with_categories=true) %}
      <p class="mensagem {{ categoria }}" role="alert">{{ mensagem }}</p>
    {% endfor %}
    {% block conteudo %}{% endblock %}
  </main>
  <script src="{{ url_for('static', filename='script.js') }}"></script>
</body>
</html>
```

## templates/cliente_form.html

```html
{% extends "base.html" %}
{% from "macros.html" import csrf %}
{% block titulo %}Cliente{% endblock %}
{% block conteudo %}
<form class="cartao" method="post" novalidate>
  <h1>{{ 'Novo cliente' if novo else 'Editar cliente' }}</h1>
  {{ csrf() }}
  <label>Nome
    <input name="nome" value="{{ dados.get('nome', '') }}" maxlength="100" required data-validar="nome">
  </label>
  <label>CPF
    <input name="cpf" value="{{ dados.get('cpf', '') }}" inputmode="numeric" maxlength="14"
           placeholder="000.000.000-00" required data-mascara="cpf" data-validar="cpf">
  </label>
  <label>E-mail
    <input type="email" name="email" value="{{ dados.get('email', '') }}" maxlength="254" required data-validar="email">
  </label>
  <label>Telefone
    <input name="telefone" value="{{ dados.get('telefone', '') }}" inputmode="numeric" maxlength="15"
           placeholder="(00) 00000-0000" required data-mascara="telefone" data-validar="telefone">
  </label>
  <button>Salvar</button>
  <a href="{{ url_for('clientes') }}">Cancelar</a>
</form>
{% endblock %}
```

## templates/clientes.html

```html
{% extends "base.html" %}
{% from "macros.html" import topo, excluir %}
{% block titulo %}Clientes{% endblock %}
{% block conteudo %}
{{ topo("Clientes", busca, "Buscar por nome, CPF ou e-mail", url_for('cliente_form'), "Novo cliente") }}
<div class="tabela"><table>
  <tr><th>Nome</th><th>CPF</th><th>E-mail</th><th>Telefone</th><th>Cadastrado em</th><th>Última edição</th><th>Ações</th></tr>
  {% for c in lista %}
  <tr><td>{{ c['nome'] }}</td><td>{{ c['cpf']|cpf }}</td><td>{{ c['email'] }}</td><td>{{ c['telefone']|telefone }}</td>
    <td>{{ c['criado_em']|data }}</td><td>{{ c['atualizado_em']|data }}</td>
    <td class="acoes"><a href="{{ url_for('cliente_form', registro_id=c['id']) }}">Editar</a>
      {{ excluir(url_for('cliente_excluir', registro_id=c['id'])) }}</td></tr>
  {% else %}<tr><td colspan="7">Nenhum registro encontrado.</td></tr>{% endfor %}
</table></div>
{% endblock %}
```

## templates/criar_conta.html

```html
{% extends "base.html" %}
{% from "macros.html" import csrf %}
{% block titulo %}Criar conta{% endblock %}
{% block conteudo %}
<form class="cartao" method="post" novalidate>
  <h1>Criar conta</h1>
  {{ csrf() }}
  <label>Nome
    <input name="nome" value="{{ dados.get('nome', '') }}" maxlength="100" required data-validar="nome">
  </label>
  <label>E-mail
    <input type="email" name="email" value="{{ dados.get('email', '') }}" maxlength="254" required data-validar="email">
  </label>
  <label>Senha
    <input type="password" name="senha" maxlength="128" required data-validar="senha">
  </label>
  <small>Mínimo de 8 caracteres, com maiúscula, minúscula e número ou símbolo.</small>
  <label>Confirmar senha
    <input type="password" name="confirmacao" maxlength="128" required data-validar="confirmacao">
  </label>
  <button>Criar conta</button>
  <a href="{{ url_for('login') }}">Já tenho conta. Entrar</a>
</form>
{% endblock %}
```

## templates/login.html

```html
{% extends "base.html" %}
{% from "macros.html" import csrf %}
{% block titulo %}Login{% endblock %}
{% block conteudo %}
<form class="cartao" method="post" novalidate>
  <h1>🅿️ Estacionamento</h1>
  {{ csrf() }}
  <label>E-mail
    <input type="email" name="email" value="{{ email }}" required data-validar="email">
  </label>
  <label>Senha
    <input type="password" name="senha" required>
  </label>
  <button>Entrar</button>
  <a href="{{ url_for('criar_conta') }}">Não tem conta? Criar conta</a>
</form>
{% endblock %}
```

## templates/macros.html

```html
{# Pedaços de tela reaproveitados #}
{% macro csrf() %}<input type="hidden" name="csrf" value="{{ token_csrf() }}">{% endmacro %}

{% macro topo(titulo, busca, dica, link_novo, texto_novo) %}
<div class="topo">
  <h1>{{ titulo }}</h1>
  <a class="botao" href="{{ link_novo }}">{{ texto_novo }}</a>
</div>
<form class="busca" method="get">
  <input name="busca" value="{{ busca }}" placeholder="{{ dica }}">
  <button class="secundario">Buscar</button>
</form>
{% endmacro %}

{% macro excluir(rota) %}
<form method="post" action="{{ rota }}" data-confirmar="Deseja mesmo excluir este registro?">
  {{ csrf() }}<button class="perigo">Excluir</button>
</form>
{% endmacro %}
```

## templates/movimentacao_form.html

```html
{% extends "base.html" %}
{% from "macros.html" import csrf %}
{% block titulo %}Movimentação{% endblock %}
{% block conteudo %}
<form class="cartao" method="post" novalidate>
  <h1>{{ 'Registrar entrada' if novo else 'Editar movimentação' }}</h1>
  {{ csrf() }}
  {% if not lista_veiculos %}<p class="mensagem erro">Nenhum veículo cadastrado.</p>{% endif %}
  {% if not lista_vagas %}<p class="mensagem erro">Nenhuma vaga cadastrada. <a href="{{ url_for('vaga_form') }}">Cadastrar vaga</a></p>{% endif %}
  <a href="{{ url_for('veiculo_form') }}">+ Cadastrar novo veículo</a>
  <label>Veículo
    <select name="veiculo_id" required>
      <option value="">Selecione</option>
      {% for c in lista_veiculos %}
      <option value="{{ c['id'] }}" {% if dados.get('veiculo_id')|string == c['id']|string %}selected{% endif %}>{{ c['placa'] }} — {{ c['modelo'] }} ({{ c['categoria'] or c['tipo'] }})</option>
      {% endfor %}
    </select>
  </label>
  <label>Vaga
    <select name="vaga_id" required>
      <option value="">Selecione</option>
      {% for a in lista_vagas %}
      <option value="{{ a['id'] }}" {% if dados.get('vaga_id')|string == a['id']|string %}selected{% endif %}>{{ a['numero'] }} ({{ a['tipo'] }}){% if a['placa'] %} — ocupada{% endif %}</option>
      {% endfor %}
    </select>
  </label>
  <button>Salvar</button>
  <a href="{{ url_for('movimentacoes') }}">Cancelar</a>
</form>
{% endblock %}
```

## templates/movimentacoes.html

```html
{% extends "base.html" %}
{% from "macros.html" import topo, excluir, csrf %}
{% block titulo %}Movimentações{% endblock %}
{% block conteudo %}
{{ topo("Movimentações", busca, "Buscar por placa ou vaga", url_for('movimentacao_form'), "Registrar entrada") }}
<div class="tabela"><table>
  <tr><th>Placa</th><th>Vaga</th><th>Entrada</th><th>Saída</th><th>Valor</th><th>Ações</th></tr>
  {% for m in lista %}
  <tr><td>{{ m['placa'] }}</td><td>{{ m['numero'] }}</td><td>{{ m['entrada']|data }}</td>
    <td>{{ m['saida']|data }}</td><td>{{ m['valor_centavos']|dinheiro }}</td>
    <td class="acoes">
      {% if not m['saida'] %}
        <form method="post" action="{{ url_for('registrar_saida', registro_id=m['id']) }}"
              data-confirmar="Registrar a saída deste veículo?">{{ csrf() }}<button>Saída</button></form>
        <a href="{{ url_for('movimentacao_form', registro_id=m['id']) }}">Editar</a>
      {% endif %}
      {{ excluir(url_for('movimentacao_excluir', registro_id=m['id'])) }}</td></tr>
  {% else %}<tr><td colspan="6">Nenhum registro encontrado.</td></tr>{% endfor %}
</table></div>
{% endblock %}
```

## templates/painel.html

```html
{% extends "base.html" %}
{% block titulo %}Painel{% endblock %}
{% block conteudo %}
<h1>Painel</h1>
<div class="grade">
  <div class="numero"><b>{{ totais['vagas'] - totais['ocupadas'] }}</b>Vagas livres</div>
  <div class="numero"><b>{{ totais['ocupadas'] }}</b>Vagas ocupadas</div>
  <div class="numero"><b>{{ totais['clientes'] }}</b>Clientes</div>
  <div class="numero"><b>{{ totais['veiculos'] }}</b>Veículos</div>
</div>
<p><a class="botao" href="{{ url_for('movimentacao_form') }}">Registrar entrada</a></p>
<h2>Mapa de vagas</h2>
<div class="grade">
  {% for vaga in vagas %}
    <div class="vaga {{ 'ocupada' if vaga['placa'] else 'livre' }}">
      <b>{{ vaga['numero'] }}</b>{{ vaga['tipo'] }}<br>{{ vaga['placa'] or 'Livre' }}
    </div>
  {% else %}
    <p>Nenhuma vaga cadastrada.</p>
  {% endfor %}
</div>
<p><small>Preço por hora iniciada: Carro {{ precos['Carro']|dinheiro }} · Moto {{ precos['Moto']|dinheiro }}</small></p>
{% endblock %}
```

## templates/usuario_form.html

```html
{% extends "base.html" %}
{% from "macros.html" import csrf %}
{% block titulo %}Usuário{% endblock %}
{% block conteudo %}
<form class="cartao" method="post" novalidate>
  <h1>{% if primeiro %}Criar administrador{% elif novo %}Novo usuário{% else %}Editar usuário{% endif %}</h1>
  {{ csrf() }}
  <label>Nome
    <input name="nome" value="{{ dados.get('nome', '') }}" maxlength="100" required data-validar="nome">
  </label>
  <label>E-mail
    <input type="email" name="email" value="{{ dados.get('email', '') }}" maxlength="254" required data-validar="email">
  </label>
  {% if not primeiro %}
  <label>Perfil
    <select name="perfil" required>
      <option value="operador">Operador</option>
      <option value="admin" {% if dados.get('perfil') == 'admin' %}selected{% endif %}>Administrador</option>
    </select>
  </label>
  {% endif %}
  <label>Senha {% if not novo %}<small>(deixe em branco para manter a atual)</small>{% endif %}
    <input type="password" name="senha" maxlength="128" data-validar="senha" {% if novo %}required{% endif %}>
  </label>
  <small>Mínimo de 8 caracteres, com maiúscula, minúscula e número ou símbolo.</small>
  <label>Confirmar senha
    <input type="password" name="confirmacao" maxlength="128" data-validar="confirmacao" {% if novo %}required{% endif %}>
  </label>
  <button>Salvar</button>
  {% if not primeiro %}<a href="{{ url_for('usuarios') }}">Cancelar</a>{% endif %}
</form>
{% endblock %}
```

## templates/usuarios.html

```html
{% extends "base.html" %}
{% from "macros.html" import topo, excluir %}
{% block titulo %}Usuários{% endblock %}
{% block conteudo %}
{{ topo("Usuários", busca, "Buscar por nome ou e-mail", url_for('usuario_form'), "Novo usuário") }}
<div class="tabela"><table>
  <tr><th>Nome</th><th>E-mail</th><th>Perfil</th><th>Cadastrado em</th><th>Última edição</th><th>Ações</th></tr>
  {% for u in lista %}
  <tr><td>{{ u['nome'] }}</td><td>{{ u['email'] }}</td><td>{{ u['perfil'] }}</td>
    <td>{{ u['criado_em']|data }}</td><td>{{ u['atualizado_em']|data }}</td>
    <td class="acoes"><a href="{{ url_for('usuario_form', registro_id=u['id']) }}">Editar</a>
      {{ excluir(url_for('usuario_excluir', registro_id=u['id'])) }}</td></tr>
  {% else %}<tr><td colspan="6">Nenhum registro encontrado.</td></tr>{% endfor %}
</table></div>
{% endblock %}
```

## templates/vaga_form.html

```html
{% extends "base.html" %}
{% from "macros.html" import csrf %}
{% block titulo %}Vaga{% endblock %}
{% block conteudo %}
<form class="cartao" method="post" novalidate>
  <h1>{{ 'Nova vaga' if novo else 'Editar vaga' }}</h1>
  {{ csrf() }}
  <label>Número da vaga
    <input name="numero" value="{{ dados.get('numero', '') }}" maxlength="5" placeholder="A01"
           required data-mascara="vaga">
  </label>
  <label>Tipo
    <select name="tipo" required>
      <option value="">Selecione</option>
      {% for t in ['Carro', 'Moto'] %}<option {% if dados.get('tipo') == t %}selected{% endif %}>{{ t }}</option>{% endfor %}
    </select>
  </label>
  <button>Salvar</button>
  <a href="{{ url_for('vagas') }}">Cancelar</a>
</form>
{% endblock %}
```

## templates/vagas.html

```html
{% extends "base.html" %}
{% from "macros.html" import topo, excluir %}
{% block titulo %}Vagas{% endblock %}
{% block conteudo %}
{{ topo("Vagas", busca, "Buscar pelo número", url_for('vaga_form'), "Nova vaga") }}
<div class="tabela"><table>
  <tr><th>Número</th><th>Tipo</th><th>Situação</th><th>Cadastrado em</th><th>Última edição</th><th>Ações</th></tr>
  {% for a in lista %}
  <tr><td>{{ a['numero'] }}</td><td>{{ a['tipo'] }}</td><td>{{ 'Ocupada (' ~ a['placa'] ~ ')' if a['placa'] else 'Livre' }}</td>
    <td>{{ a['criado_em']|data }}</td><td>{{ a['atualizado_em']|data }}</td>
    <td class="acoes"><a href="{{ url_for('vaga_form', registro_id=a['id']) }}">Editar</a>
      {{ excluir(url_for('vaga_excluir', registro_id=a['id'])) }}</td></tr>
  {% else %}<tr><td colspan="6">Nenhum registro encontrado.</td></tr>{% endfor %}
</table></div>
{% endblock %}
```

## templates/veiculo_form.html

```html
{% extends "base.html" %}
{% from "macros.html" import csrf %}
{% block titulo %}Veículo{% endblock %}
{% block conteudo %}
<form class="cartao" method="post" novalidate>
  <h1>{{ 'Novo veículo' if novo else 'Editar veículo' }}</h1>
  {{ csrf() }}
  {% if not donos %}<p class="mensagem erro">Nenhum cliente cadastrado. <a href="{{ url_for('cliente_form') }}">Cadastrar cliente</a></p>{% endif %}
  <label>Placa
    <input name="placa" value="{{ dados.get('placa', '') }}" maxlength="8" placeholder="ABC1D23"
           required data-mascara="placa" data-validar="placa">
  </label>
  <label>Modelo
    <input name="modelo" value="{{ dados.get('modelo', '') }}" minlength="2" maxlength="50" required>
  </label>
  <label>Cor
    <input name="cor" value="{{ dados.get('cor', '') }}" minlength="3" maxlength="30" required>
  </label>
  <label>Categoria
    <select name="categoria" required>
      <option value="">Selecione</option>
      {% for t in categorias %}<option {% if dados.get('categoria') == t %}selected{% endif %}>{{ t }}</option>{% endfor %}
    </select>
  </label>
  <label>Cliente
    <select name="cliente_id" required>
      <option value="">Selecione</option>
      {% for c in donos %}
      <option value="{{ c['id'] }}" {% if dados.get('cliente_id')|string == c['id']|string %}selected{% endif %}>{{ c['nome'] }} — {{ c['cpf']|cpf }}</option>
      {% endfor %}
    </select>
  </label>
  <button>Salvar</button>
  <a href="{{ url_for('veiculos') }}">Cancelar</a>
</form>
{% endblock %}
```

## templates/veiculos.html

```html
{% extends "base.html" %}
{% from "macros.html" import topo, excluir %}
{% block titulo %}Veículos{% endblock %}
{% block conteudo %}
{{ topo("Veículos", busca, "Buscar por placa, modelo ou dono", url_for('veiculo_form'), "Novo veículo") }}
<div class="tabela"><table>
  <tr><th>Placa</th><th>Modelo</th><th>Cor</th><th>Categoria</th><th>Cliente</th><th>Cadastrado em</th><th>Última edição</th><th>Ações</th></tr>
  {% for c in lista %}
  <tr><td>{{ c['placa'] }}</td><td>{{ c['modelo'] }}</td><td>{{ c['cor'] }}</td><td>{{ c['categoria'] or 'Não informada' }}</td><td>{{ c['dono'] }}</td>
    <td>{{ c['criado_em']|data }}</td><td>{{ c['atualizado_em']|data }}</td>
    <td class="acoes"><a href="{{ url_for('veiculo_form', registro_id=c['id']) }}">Editar</a>
      {{ excluir(url_for('veiculo_excluir', registro_id=c['id'])) }}</td></tr>
  {% else %}<tr><td colspan="8">Nenhum registro encontrado.</td></tr>{% endfor %}
</table></div>
{% endblock %}
```

## static/estilo.css

```css
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, Arial, sans-serif; background: #f1f4f8; color: #1d2733; }
header { display: flex; flex-wrap: wrap; align-items: center; gap: 16px; padding: 12px 24px; background: #12355b; color: #fff; }
header nav { display: flex; flex-wrap: wrap; gap: 14px; flex: 1; }
header a { color: #fff; text-decoration: none; }
header a:hover { text-decoration: underline; }
header form { display: flex; align-items: center; gap: 10px; }
main { max-width: 1000px; margin: 0 auto; padding: 24px 16px; }
h1 { font-size: 1.5rem; margin: 0 0 8px; }

button, .botao { display: inline-block; border: 0; border-radius: 6px; padding: 9px 16px; background: #1769d1;
  color: #fff; font: inherit; cursor: pointer; text-decoration: none; }
button:hover, .botao:hover { filter: brightness(1.1); }
.secundario { background: #5b6b7c; }
.perigo { background: #c0392b; }

input, select { width: 100%; padding: 9px; border: 1px solid #b8c4d2; border-radius: 6px; font: inherit; background: #fff; }
input.invalido, select.invalido { border-color: #c0392b; }
.aviso { display: block; color: #c0392b; font-size: .85rem; font-weight: normal; }

.cartao { display: flex; flex-direction: column; gap: 12px; max-width: 420px; margin: 24px auto; padding: 24px;
  background: #fff; border-radius: 10px; box-shadow: 0 2px 12px #0002; }
.cartao label { display: flex; flex-direction: column; gap: 4px; font-weight: 600; }
.cartao a { text-align: center; }

.mensagem { padding: 12px 16px; border-radius: 6px; }
.mensagem.sucesso { background: #dcf5e3; color: #17692f; border: 1px solid #9bd8ac; }
.mensagem.erro { background: #fde3e0; color: #98231a; border: 1px solid #f0aca5; }

.topo { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
.busca { display: flex; gap: 8px; margin: 12px 0; }
.tabela { overflow-x: auto; background: #fff; border-radius: 8px; box-shadow: 0 1px 6px #0001; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 10px 12px; vertical-align: middle; text-align: left; border-bottom: 1px solid #e3e8ee; }
td, th { white-space: nowrap; }
.acoes > * { display: inline-block; vertical-align: middle; margin-right: 8px; }
.acoes form { display: inline-block; }
.acoes button { padding: 5px 10px; }

.grade { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 12px; }
.numero, .vaga { padding: 16px; border-radius: 8px; background: #fff; box-shadow: 0 1px 6px #0001; text-align: center; }
.numero b { display: block; font-size: 2rem; color: #12355b; }
.vaga b { display: block; font-size: 1.3rem; }
.vaga.livre { background: #dcf5e3; }
.vaga.ocupada { background: #fde3e0; }
```

## static/script.js

```javascript
// Front-end: máscaras e validações. O back-end (Python) valida tudo de novo.

const soNumeros = (texto) => texto.replace(/\D/g, "");

// ---------- Máscaras: formatam enquanto o usuário digita ----------
const mascaras = {
  cpf: (v) => soNumeros(v).slice(0, 11)
    .replace(/(\d{3})(\d)/, "$1.$2")
    .replace(/(\d{3})(\d)/, "$1.$2")
    .replace(/(\d{3})(\d{1,2})$/, "$1-$2"),
  telefone: (v) => {
    const n = soNumeros(v).slice(0, 11);
    if (n.length <= 2) return n;
    if (n.length <= 6) return `(${n.slice(0, 2)}) ${n.slice(2)}`;
    return `(${n.slice(0, 2)}) ${n.slice(2, -4)}-${n.slice(-4)}`;
  },
  placa: (v) => {
    const p = v.toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 7);
    return /^[A-Z]{3}\d{4}$/.test(p) ? `${p.slice(0, 3)}-${p.slice(3)}` : p;
  },
  vaga: (v) => v.toUpperCase().replace(/[^A-Z0-9]/g, ""),
};

// ---------- Validações: devolvem "" (ok) ou a mensagem de erro ----------
function cpfValido(cpf) {
  const n = soNumeros(cpf);
  if (n.length !== 11 || /^(\d)\1{10}$/.test(n)) return false;
  for (const posicao of [9, 10]) {
    let soma = 0;
    for (let i = 0; i < posicao; i++) soma += Number(n[i]) * (posicao + 1 - i);
    if (((soma * 10) % 11) % 10 !== Number(n[posicao])) return false;
  }
  return true;
}

const validacoes = {
  nome: (v) => /^[\p{L} '.\-]{3,100}$/u.test(v) ? "" : "Mínimo de 3 letras, sem números.",
  cpf: (v) => cpfValido(v) ? "" : "CPF inválido.",
  email: (v) => /^[A-Za-z0-9_%+\-]+(\.[A-Za-z0-9_%+\-]+)*@([A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$/.test(v)
    ? "" : "E-mail inválido.",
  telefone: (v) => /^[1-9]{2}(9\d{8}|[2-5]\d{7})$/.test(soNumeros(v)) ? "" : "Telefone inválido.",
  placa: (v) => /^[A-Z]{3}\d[A-Z0-9]\d{2}$/.test(v.replace("-", "")) ? "" : "Placa inválida.",
  senha: (v) => v.length >= 8 && /\p{Lu}/u.test(v) && /\p{Ll}/u.test(v) && /[^\p{L}\s]/u.test(v)
    ? "" : "Senha fraca.",
  confirmacao: (v, form) => v === form.elements.senha.value ? "" : "As senhas não conferem.",
};

function validarCampo(campo) {
  const valor = campo.type === "password" ? campo.value : campo.value.trim();
  let erro = "";
  if (campo.required && !valor) erro = "Campo obrigatório.";
  else if (valor && campo.minLength > 0 && valor.length < campo.minLength) {
    erro = `Mínimo de ${campo.minLength} caracteres.`;
  } else if (campo.dataset.validar && (valor || campo.dataset.validar === "confirmacao")) {
    erro = validacoes[campo.dataset.validar](valor, campo.form);
  }

  // mostra (ou apaga) a mensagem abaixo do campo
  let aviso = campo.parentElement.querySelector(".aviso");
  if (!aviso) {
    aviso = document.createElement("span");
    aviso.className = "aviso";
    campo.parentElement.appendChild(aviso);
  }
  aviso.textContent = erro;
  campo.classList.toggle("invalido", erro !== "");
  return erro === "";
}

document.querySelectorAll("[data-mascara]").forEach((campo) => {
  const aplicar = () => { campo.value = mascaras[campo.dataset.mascara](campo.value); };
  campo.addEventListener("input", aplicar);
  aplicar();
});

document.querySelectorAll("form.cartao").forEach((form) => {
  const campos = [...form.querySelectorAll("input:not([type=hidden]), select")];
  campos.forEach((c) => c.addEventListener("blur", () => validarCampo(c)));
  form.addEventListener("submit", (evento) => {
    const resultados = campos.map(validarCampo); // valida todos de uma vez
    if (resultados.includes(false)) evento.preventDefault(); // não envia
  });
});

document.querySelectorAll("form[data-confirmar]").forEach((form) => {
  form.addEventListener("submit", (evento) => {
    if (!confirm(form.dataset.confirmar)) evento.preventDefault();
  });
});
```

## tests/test_sistema.py

```python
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

    def test_datas(self):
        self.cliente()
        self.post("/veiculos/novo", placa="ABC1D23", modelo="Gol", cor="Prata", categoria="SUV", cliente_id="1")
        self.post("/vagas/nova", numero="A01", tipo="Carro")
        with sistema.app.app_context():
            for tabela in ("usuarios", "clientes", "veiculos", "vagas"):
                linha = banco.consultar_um(f"SELECT criado_em, atualizado_em FROM {tabela}")
                self.assertRegex(linha["criado_em"], r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$", tabela)
                self.assertIsNone(linha["atualizado_em"], tabela)
        self.post("/clientes/1/editar", nome="Maria Souza", cpf="529.982.247-25",
                  email="maria@teste.com", telefone="(11) 91234-5678")
        with sistema.app.app_context():
            linha = banco.consultar_um("SELECT criado_em, atualizado_em FROM clientes")
        self.assertIsNotNone(linha["atualizado_em"])
        hoje = datetime.now().strftime("%d/%m/%Y")
        pagina = self.web.get("/clientes").get_data(as_text=True)
        self.assertIn(hoje, pagina)
        self.assertIn("Cadastrado em", pagina)

    def test_banco_antigo_ganha_datas(self):
        with sistema.app.app_context():
            self.cliente()
            for coluna in ("criado_em", "atualizado_em"):
                banco.executar(f"ALTER TABLE clientes DROP COLUMN {coluna}")
            banco.criar_tabelas()
            colunas = [c["name"] for c in banco.consultar("PRAGMA table_info(clientes)")]
        self.assertIn("criado_em", colunas)
        self.assertIn("atualizado_em", colunas)
        self.assertIn("—", self.web.get("/clientes").get_data(as_text=True))

    def test_preco(self):
        agora = datetime(2026, 1, 1, 10)
        self.assertEqual(sistema.calcular_valor(agora, agora + timedelta(minutes=5), "Carro"), 500)
        self.assertEqual(sistema.calcular_valor(agora, agora + timedelta(hours=1, seconds=1), "Moto"), 600)


if __name__ == "__main__":
    unittest.main()
```
