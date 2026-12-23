FROM node:22-slim

RUN apt-get update -qq \
 && apt-get install -y -qq socat >/dev/null 2>&1 \
 && rm -rf /var/lib/apt/lists/*

# Pin firebase-tools version so build-time assertions remain deterministic.
RUN npm i -g firebase-tools@16.0.1 --silent

COPY patch-firebase.mjs /patch-firebase.mjs
RUN node /patch-firebase.mjs && rm -f /patch-firebase.mjs

COPY firebase.json /firebase.json

EXPOSE 9099
WORKDIR /

# Auth emulator binds to 127.0.0.1:9199 inside the container; socat bridges
# container eth0:9099 -> 127.0.0.1:9199 so Docker `-p 127.0.0.1:9099:9099` works.
CMD ["sh", "-c", "socat TCP-LISTEN:9099,reuseaddr,fork TCP:127.0.0.1:9199 & if [ -f /export/firebase-export-metadata.json ]; then exec firebase emulators:start --only auth --project bcny-arc-server --import /export; else exec firebase emulators:start --only auth --project bcny-arc-server; fi"]
