# gaiola-ollama: o binário e as bibliotecas do Ollama, copiados da imagem oficial auditada
# (IMG_OLLAMA, fixada por digest, usada só como fonte de arquivos), sobre a base Debian
# construída aqui. É o mesmo que a imagem oficial faz sobre o Ubuntu, sem os pacotes de sistema
# dela. Roda como usuário comum; os modelos ficam em /dados/models.
ARG IMG_OLLAMA
ARG IMG_BASE
FROM ${IMG_OLLAMA} AS fonte

FROM ${IMG_BASE}
# ca-certificates (Debian, assinado): o `make modelo` puxa do registry.ollama.ai por TLS com
# verificação. Em produção o container não tem rota para a internet.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && apt-get clean && rm -rf /var/lib/apt/lists/*
COPY --from=fonte /usr/bin/ollama /usr/bin/ollama
COPY --from=fonte /usr/lib/ollama /usr/lib/ollama
ENV OLLAMA_HOST=0.0.0.0:11434 \
    OLLAMA_MODELS=/dados/models \
    HOME=/tmp \
    NVIDIA_VISIBLE_DEVICES=all \
    NVIDIA_DRIVER_CAPABILITIES=compute,utility \
    LD_LIBRARY_PATH=/usr/local/nvidia/lib:/usr/local/nvidia/lib64
USER 1000:1000
EXPOSE 11434
ENTRYPOINT ["/usr/bin/ollama"]
CMD ["serve"]
