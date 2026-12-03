# Build context: repository root (needs libsilent/ and backend/)
FROM docker.io/library/python:3.13-slim-trixie AS libbuild
RUN echo 'APT::Sandbox::User "root";' > /etc/apt/apt.conf.d/99rootless \
 && apt-get update && apt-get install -y --no-install-recommends \
      build-essential cmake libssl-dev && rm -rf /var/lib/apt/lists/*
COPY libsilent/CMakeLists.txt /src/libsilent/CMakeLists.txt
COPY libsilent/src /src/libsilent/src
COPY libsilent/include /src/libsilent/include
RUN cmake -S /src/libsilent -B /tmp/b -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_TYPE=Release \
 && cmake --build /tmp/b -j2

FROM docker.io/library/python:3.13-slim-trixie
RUN echo 'APT::Sandbox::User "root";' > /etc/apt/apt.conf.d/99rootless \
 && apt-get update && apt-get install -y --no-install-recommends libssl3t64 \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app LIBSILENT_PATH=/usr/local/lib/libsilent.so
COPY --from=libbuild /tmp/b/libsilent.so /usr/local/lib/libsilent.so
WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app ./app
# DB path is relative (silent-chat.db) -> run from the /data volume
WORKDIR /data
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips=*"]
