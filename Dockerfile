# 第一階段：把套件打成 wheel
FROM python:3.12-slim AS build
WORKDIR /build
COPY . .
RUN pip wheel --no-deps --no-cache-dir -w /wheels .

# 第二階段：只裝 wheel，不留原始碼
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1
COPY --from=build /wheels /tmp/wheels
RUN pip install --no-cache-dir "$(ls /tmp/wheels/log_dlp-*.whl)[server]" && rm -rf /tmp/wheels
EXPOSE 8080
CMD ["log-dlp", "serve"]
