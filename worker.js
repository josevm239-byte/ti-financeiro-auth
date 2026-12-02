
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    const headers = {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "https://josevm239-byte.github.io",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Cache-Control": "no-store"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }

    if (url.pathname !== "/validar" || request.method !== "POST") {
      return new Response(
        JSON.stringify({
          sucesso: false,
          mensagem: "Rota não encontrada."
        }),
        { status: 404, headers }
      );
    }

    return new Response(
      JSON.stringify({
        sucesso: false,
        mensagem: "Validador ainda não configurado."
      }),
      { status: 501, headers }
    );
  }
};
