# CyberGuard AI — production image for Cloud Run (and any container host).
# Builds the frontend, then runs the Express API (which serves the built UI)
# together with the Python fraud-scoring models in one container.

# ---- Stage 1: build the frontend ----
FROM node:22-slim AS frontend
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# ---- Stage 2: runtime (Node + Python bundled, no apt needed) ----
FROM nikolaik/python-nodejs:python3.12-nodejs22-slim AS runtime
ENV NODE_ENV=production \
    PORT=8080 \
    STATIC_DIR=/app/frontend/dist \
    DATA_FILE=/tmp/cyberguard-db.json \
    PYTHON=python3

WORKDIR /app

# Python ML dependencies.
COPY requirements.txt ./
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt

# Backend production dependencies.
COPY backend/package*.json ./backend/
RUN npm ci --omit=dev --prefix backend

# Application code.
COPY backend/ ./backend/
COPY --from=frontend /app/frontend/dist ./frontend/dist

# Pre-train the models at build time so the first request is fast and the
# artifacts are baked into the image (the models dir is otherwise gitignored).
RUN python3 backend/ml/train_fraud_model.py

EXPOSE 8080
CMD ["node", "backend/src/server.js"]
