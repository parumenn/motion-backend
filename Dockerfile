FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm install

# ベースイメージ同梱 npm 10.x の依存に CRITICAL（tar 6.2.1 / CVE-2026-59873、
# cross-spawn 7.0.3 / CVE-2026-137199）が公開され CI の Trivy ゲートに掛かるため、
# 同梱 npm を 11.21.3 へ更新する（tar 7.5.22 を同梱し、cross-spawn は同梱されない）。
# 実行時も npx が必要なため、myboard api のような npm 除去はできない。
RUN npm install -g npm@11.21.3

COPY . .

EXPOSE 3000

CMD ["npx", "tsx", "src/server.ts"]