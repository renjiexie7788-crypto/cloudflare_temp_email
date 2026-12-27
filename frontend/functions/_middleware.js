export async function onRequest(context) {
  const { request, env, next } = context;
  const password = env.SITE_PASSWORD;
  const auth = request.headers.get('Authorization') || '';
  if (password && auth.startsWith('Basic ')) {
    try {
      const bytes = Uint8Array.from(atob(auth.slice(6)), (c) => c.charCodeAt(0));
      const decoded = new TextDecoder().decode(bytes);
      const sep = decoded.indexOf(':');
      if (sep !== -1 && decoded.slice(0, sep) === 'admin' && decoded.slice(sep + 1) === password) {
        return next();
      }
    } catch {}
  }
  return new Response('Unauthorized', {
    status: 401,
    headers: {
      'WWW-Authenticate': 'Basic realm="mail.rjpst.com", charset="UTF-8"',
      'Cache-Control': 'no-store',
    },
  });
}
