import http.client
import os
import ssl
from urllib.parse import urlsplit

proxy = urlsplit(os.environ["HTTPS_PROXY"])
target = urlsplit(os.environ["GLITCHDECK_TARGET"])
context = ssl.create_default_context(cafile=os.environ["GLITCHDECK_CA_CERT"])

for path, body in [("/plain", b"smoke\n"), ("/events", b"data: first\n\n")]:
    connection = http.client.HTTPSConnection(proxy.hostname, proxy.port, context=context, timeout=10)
    try:
        connection.set_tunnel(target.hostname, target.port)
        connection.request("GET", path)
        response = connection.getresponse()
        actual = response.read()
        assert response.status == 200 and actual == body, (path, response.status, actual)
    finally:
        connection.close()
