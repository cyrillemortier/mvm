#!/usr/bin/env python3
"""Relais TCP <-> socket unix, pour joindre le Keycloak de l'hôte depuis un netns de test.
Les sockets unix ne dépendent pas du namespace réseau : un relais côté hôte expose
127.0.0.1:8080 sur un socket, un relais dans le netns le réexpose en TCP local.
  tcp-unix-relay.py unix-listen <chemin.sock> <hôte:port>   (côté hôte)
  tcp-unix-relay.py tcp-listen  <hôte:port> <chemin.sock>   (dans le netns)"""
import asyncio, os, sys


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except Exception:
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


def handler(connect):
    async def h(cr, cw):
        try:
            ur, uw = await connect()
        except Exception:
            cw.close()
            return
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
    return h


async def main():
    mode, a, b = sys.argv[1:4]
    if mode == "unix-listen":
        host, port = b.rsplit(":", 1)
        if os.path.exists(a):
            os.unlink(a)
        srv = await asyncio.start_unix_server(handler(lambda: asyncio.open_connection(host, int(port))), a)
    else:
        host, port = a.rsplit(":", 1)
        srv = await asyncio.start_server(handler(lambda: asyncio.open_unix_connection(b)), host, int(port), reuse_address=True)
    async with srv:
        await srv.serve_forever()

asyncio.run(main())
