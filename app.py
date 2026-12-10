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


def salvar(tabela, dados, registro_id=None):
    """INSERT (registro novo) ou UPDATE (edição)."""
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
