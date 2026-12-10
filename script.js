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
