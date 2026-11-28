import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

class HttpSmoke {
    public static void main(String[] args) throws Exception {
        var proxy = URI.create(System.getenv("HTTPS_PROXY"));
        try (var client = HttpClient.newBuilder()
                .proxy(ProxySelector.of(new InetSocketAddress(proxy.getHost(), proxy.getPort())))
                .connectTimeout(Duration.ofSeconds(10))
                .build()) {
            var request = HttpRequest.newBuilder(URI.create(System.getenv("GLITCHDECK_TARGET") + "/plain"))
                    .timeout(Duration.ofSeconds(10)).build();
            var response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200 || !response.body().equals("smoke\n")) {
                throw new IllegalStateException("Unexpected response: " + response.statusCode() + " " + response.body());
            }
        }
    }
}
