# Vendored assets

`htmx.min.js` is htmx 4.0.0, not modified, from
<https://cdn.jsdelivr.net/npm/htmx.org@4.0.0/dist/htmx.min.js>. htmx has the
Zero-Clause BSD license (<https://github.com/bigskysoftware/htmx>).

`lotusweb` and `lotusfsweb` each vendor this file, because the two crates
share no code. The two copies are the same build. Update them together.

The server embeds the file at build time. Thus the pages need no network
access other than the connection from the browser to the server.
