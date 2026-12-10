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
