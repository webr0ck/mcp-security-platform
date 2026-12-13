FROM mcphub-sdk:base
WORKDIR /app
COPY server.py soc_feed.py gateway_auth.py /app/
USER 1001:1001
ENV PORT=8443
CMD ["python", "server.py"]
