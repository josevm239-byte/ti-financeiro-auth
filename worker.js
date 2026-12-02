
let jwksCache = null;
let jwksExpiresAt = 0;

function resposta(sucesso, mensagem, status, identidade = null) {
  return new Response(
    JSON.stringify({
      sucesso,
      mensagem,
      ...(identidade ? { identidade } : {})
    }),
    {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store"
      }
    }
  );
}

function compararSegredos(a, b) {
  if (!a || !b) return false;

  const encoder = new TextEncoder();
  const x = encoder.encode(a);
  const y = encoder.encode(b);

  if (x.length !== y.length) return false;

  let diferenca = 0;

  for (let i = 0; i < x.length; i++) {
    diferenca |= x[i] ^ y[i];
  }

  return diferenca === 0;
}

function decodificarBase64Url(valor) {
  const base64 = valor
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const ajustado = base64.padEnd(
    Math.ceil(base64.length / 4) * 4,
    "="
  );

  const binario = atob(ajustado);
  const bytes = new Uint8Array(binario.length);

  for (let i = 0; i < binario.length; i++) {
    bytes[i] = binario.charCodeAt(i);
  }

  return bytes;
}

function decodificarJsonBase64Url(valor) {
  const bytes = decodificarBase64Url(valor);
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function obterChavesGoogle() {
  const agora = Date.now();

  if (jwksCache && agora < jwksExpiresAt) {
    return jwksCache;
  }

  const respostaGoogle = await fetch(
    "https://www.googleapis.com/oauth2/v3/certs"
  );

  if (!respostaGoogle.ok) {
    throw new Error("Não foi possível consultar as chaves do Google.");
  }

  const dados = await respostaGoogle.json();

  if (!Array.isArray(dados.keys)) {
    throw new Error("Formato de chaves do Google inválido.");
  }

  const cacheControl =
    respostaGoogle.headers.get("Cache-Control") || "";

  const maxAge = cacheControl.match(/max-age=(\d+)/i);

  const segundos = maxAge
    ? Math.min(Math.max(Number(maxAge[1]), 60), 21600)
    : 3600;

  jwksCache = dados.keys;
  jwksExpiresAt = agora + segundos * 1000;

  return jwksCache;
}

async function validarToken(token, clientId, expectedNonce) {
  if (typeof token !== "string" || token.length > 12000) {
    throw new Error("Token inválido.");
  }

  const partes = token.split(".");

  if (partes.length !== 3) {
    throw new Error("Estrutura do token inválida.");
  }

  const cabecalho = decodificarJsonBase64Url(partes[0]);
  const claims = decodificarJsonBase64Url(partes[1]);
    if (
    typeof expectedNonce !== "string" ||
    !/^[A-Za-z0-9_-]{20,128}$/.test(expectedNonce)
  ) {
    throw new Error("Solicitação de autenticação inválida.");
  }

  if (
    typeof claims.nonce !== "string" ||
    claims.nonce !== expectedNonce
  ) {
    throw new Error("Nonce inválido ou divergente.");
  }

  if (cabecalho.alg !== "RS256" || !cabecalho.kid) {
    throw new Error("Algoritmo do token inválido.");
  }

  const agora = Math.floor(Date.now() / 1000);

  const emissoresValidos = [
    "accounts.google.com",
    "https://accounts.google.com"
  ];

  if (!emissoresValidos.includes(claims.iss)) {
    throw new Error("Emissor inválido.");
  }

  const audiencias = Array.isArray(claims.aud)
    ? claims.aud
    : [claims.aud];

  if (!audiencias.includes(clientId)) {
    throw new Error("Audiência inválida.");
  }

  if (claims.azp && claims.azp !== clientId) {
    throw new Error("Parte autorizada inválida.");
  }

  if (
    !Number.isFinite(claims.exp) ||
    claims.exp <= agora
  ) {
    throw new Error("Token expirado.");
  }

  if (
    !Number.isFinite(claims.iat) ||
    claims.iat > agora + 60
  ) {
    throw new Error("Data de emissão inválida.");
  }

  if (
    claims.nbf !== undefined &&
    claims.nbf > agora + 60
  ) {
    throw new Error("Token ainda não está válido.");
  }

  if (
    claims.email_verified !== true &&
    claims.email_verified !== "true"
  ) {
    throw new Error("E-mail Google não verificado.");
  }

  if (
    typeof claims.email !== "string" ||
    !claims.email ||
    typeof claims.sub !== "string" ||
    !claims.sub
  ) {
    throw new Error("Identidade Google incompleta.");
  }

  const chaves = await obterChavesGoogle();

  const chave = chaves.find(
    item => item.kid === cabecalho.kid
  );

  if (!chave) {
    jwksCache = null;
    jwksExpiresAt = 0;

    const chavesAtualizadas = await obterChavesGoogle();

    const novaChave = chavesAtualizadas.find(
      item => item.kid === cabecalho.kid
    );

    if (!novaChave) {
      throw new Error("Chave de assinatura desconhecida.");
    }

    return verificarAssinatura(
      partes,
      novaChave,
      claims
    );
  }

  return verificarAssinatura(partes, chave, claims);
}

async function verificarAssinatura(partes, chave, claims) {
  const chavePublica = await crypto.subtle.importKey(
    "jwk",
    chave,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const assinaturaValida = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    chavePublica,
    decodificarBase64Url(partes[2]),
    new TextEncoder().encode(`${partes[0]}.${partes[1]}`)
  );

  if (!assinaturaValida) {
    throw new Error("Assinatura do token inválida.");
  }

  return {
    sub: claims.sub,
    email: claims.email.toLowerCase(),
    nome: claims.name || "",
    foto: claims.picture || ""
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname !== "/validar") {
      return resposta(false, "Rota não encontrada.", 404);
    }

    if (request.method !== "POST") {
      return resposta(false, "Método não permitido.", 405);
    }

    if (
      !env.GOOGLE_CLIENT_ID ||
      !env.TI_FINANCEIRO_SHARED_SECRET
    ) {
      return resposta(false, "Configuração incompleta.", 500);
    }

    const segredoRecebido = request.headers.get(
      "X-TI-Financeiro-Secret"
    );

    if (
      !compararSegredos(
        segredoRecebido,
        env.TI_FINANCEIRO_SHARED_SECRET
      )
    ) {
      return resposta(false, "Acesso não autorizado.", 401);
    }

    try {
      const tamanho = Number(
        request.headers.get("Content-Length") || 0
      );

      if (tamanho > 15000) {
        return resposta(false, "Requisição muito grande.", 413);
      }

      const texto = await request.text();

      if (texto.length > 15000) {
        return resposta(false, "Requisição muito grande.", 413);
      }

      const dados = JSON.parse(texto);

      const identidade = await validarToken(
        dados.credential,
        env.GOOGLE_CLIENT_ID,
        dados.expectedNonce
      );

      return resposta(
        true,
        "Identidade Google validada.",
        200,
        identidade
      );

    } catch (erro) {
      return resposta(
        false,
        "Não foi possível validar a credencial.",
        401
      );
    }
  }
};
