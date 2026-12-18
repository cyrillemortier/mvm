FROM golang:1.27-alpine AS go-builder

WORKDIR /src
COPY site/server/go.mod site/server/main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /vpn-site-server .

FROM nginxinc/nginx-unprivileged:1.27-alpine

COPY --from=go-builder /vpn-site-server /usr/local/bin/vpn-site-server
COPY site/theme.css /usr/share/nginx/html/theme.css
COPY site/theme.js /usr/share/nginx/html/theme.js
COPY site/index.html /usr/share/nginx/html/index.html
COPY site/doc.html /usr/share/nginx/html/doc.html
COPY site/licence.html /usr/share/nginx/html/licence.html
COPY site/changelog.html /usr/share/nginx/html/changelog.html
COPY site/mentions-legales.html /usr/share/nginx/html/mentions-legales.html
COPY site/contact.html /usr/share/nginx/html/contact.html
COPY site/robots.txt /usr/share/nginx/html/robots.txt
COPY site/sitemap.xml /usr/share/nginx/html/sitemap.xml
COPY site/llms.txt /usr/share/nginx/html/llms.txt
COPY site/THIRD-PARTY-NOTICES.txt /usr/share/nginx/html/THIRD-PARTY-NOTICES.txt
COPY rust-mesh/docs/sbom.cdx.json /usr/share/nginx/html/sbom.cdx.json
COPY site/en/ /usr/share/nginx/html/en/
COPY site/.well-known/ /usr/share/nginx/html/.well-known/
COPY site/install.sh /usr/share/nginx/html/install.sh
COPY rust-mesh/assets/icon.svg /usr/share/nginx/html/icon.svg
COPY site/apple-touch-icon.png /usr/share/nginx/html/apple-touch-icon.png
COPY site/og-logo.png /usr/share/nginx/html/og-logo.png
COPY site/downloads/ /usr/share/nginx/html/downloads/

USER 101
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/vpn-site-server", "-root", "/usr/share/nginx/html", "-addr", ":8080"]
CMD []
