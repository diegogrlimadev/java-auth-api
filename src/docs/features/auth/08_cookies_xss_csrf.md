# 08. HttpOnly, XSS, CSRF, CORS e o front-end

## Onde guardar os tokens

| Lugar | Um script malicioso lê? | Enviado sozinho pelo navegador? |
|---|---|---|
| `localStorage` | sim | não |
| Variável em memória | difícil, mas pode usá-la enquanto roda | não |
| Cookie `HttpOnly` | **não** | sim (risco de CSRF) |

Por isso: **refresh token em cookie HttpOnly** (o mais valioso, inacessível ao JavaScript) e
**access token em memória** (curto; some ao recarregar a página, e o `/refresh` traz outro).

## Os atributos do cookie

| Atributo | Protege contra |
|---|---|
| `HttpOnly` | leitura por JavaScript (`document.cookie`) |
| `Secure` | envio em HTTP sem criptografia |
| `SameSite=Strict` | envio em requisições iniciadas por outro site |
| `Path=/api/auth` | envio desnecessário para o resto da API |
| sem `Domain` | compartilhamento com subdomínios |
| prefixo `__Secure-` | o navegador só aceita se vier com `Secure` e por HTTPS |

`HttpOnly` é o nome do atributo, não tem relação com "só HTTP": o cookie continua indo por HTTPS.

## XSS

É um script do atacante rodando na **sua** página. `HttpOnly` impede que ele **copie** o refresh
token, mas não impede que faça requisições como o usuário enquanto a página estiver aberta.
Defesa principal: escapar saídas, não usar `innerHTML` com dados do usuário, política CSP no
front-end e dependências atualizadas.

## CSRF

Outro site faz o navegador da vítima chamar a sua API, e o cookie vai junto. Aqui há três barreiras:

1. A API comum usa o cabeçalho `Authorization`, que o navegador nunca preenche sozinho.
2. O cookie é `SameSite=Strict`.
3. `/refresh` e `/logout` exigem `X-CSRF-Protection`. Um formulário HTML não envia cabeçalhos
   próprios, e um `fetch` de outra origem precisa de autorização do CORS.

## CORS

É a regra do navegador sobre **quais origens** podem ler respostas da sua API. Não protege contra
`curl` e não substitui autenticação. Liste as origens exatas em `CORS_ALLOWED_ORIGINS`; nunca use
`*` com credenciais.

*Origem* e *site* não são a mesma coisa: `app.exemplo.com` e `api.exemplo.com` são origens
diferentes no mesmo site, e o cookie `Strict` funciona. Se front e API estiverem em **sites**
diferentes, ele não será enviado. Prefira o mesmo domínio a afrouxar para `SameSite=None`.

## Desenvolvimento local

Chrome e Firefox aceitam cookie `Secure` em `http://localhost`. Se o seu navegador recusar,
use **apenas no ambiente local** `app.cookie.secure: false` e um nome sem o prefixo
`__Secure-`. Acesse front e API pelo mesmo nome (`localhost` ou `127.0.0.1`, sem misturar).

## Exemplo de cliente

Ilustrativo: não faz parte dos testes do back-end. O ponto principal é **um único refresh por
vez**, inclusive entre abas (`navigator.locks`).

```js
const API = 'http://localhost:8080';
let accessToken = null;               // só em memória
let refreshing = null;

export async function login(email, password) {
  const res = await fetch(`${API}/api/auth/login`, {
    method: 'POST',
    credentials: 'include',           // aceita o cookie
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) throw new Error('Login inválido');
  accessToken = (await res.json()).accessToken;
}

function refresh() {
  refreshing ??= navigator.locks
    .request('auth-refresh', async () => {
      const res = await fetch(`${API}/api/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'X-CSRF-Protection': '1' },
      });
      accessToken = res.ok ? (await res.json()).accessToken : null;
      return res.ok;
    })
    .finally(() => { refreshing = null; });
  return refreshing;
}

export async function apiFetch(path, options = {}) {
  const call = () => fetch(`${API}${path}`, {
    ...options,
    headers: { ...options.headers, Authorization: `Bearer ${accessToken}` },
  });
  let res = await call();
  if (res.status === 401 && await refresh()) res = await call();
  return res;                         // 401 aqui: mande para a tela de login
}

export async function logout() {
  const res = await fetch(`${API}/api/auth/logout`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'X-CSRF-Protection': '1' },
  });
  // Se falhar, a sessão continua viva no servidor: avise o usuário e tente de novo.
  if (!res.ok) throw new Error('Não foi possível sair');
  accessToken = null;
}
```

A trava entre abas faz as renovações acontecerem em fila: a segunda aba já envia o cookie novo.

**Aplicativos móveis** não têm essas regras de navegador: guarde o refresh token no Keychain ou
Keystore. A API daqui foi desenhada para web; um app precisaria tratar o cookie manualmente.

Próximo: [09. Testes](09_testes.md)
