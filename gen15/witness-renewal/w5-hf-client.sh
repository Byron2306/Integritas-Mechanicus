set -eu
R=$HOME/arda-gen15-prep/out/w-renewal/run-20261214; cd $R
git -C $HOME/arda-gen14-work/arda-pq-witnesses show a22b2e6492574ac39ff42960a947b90d4716569b:tools/renew_existing.py > renew_existing.py
echo "e4710eaa5e5c2df2c1af9e81beb974382a11ee92023c4ea2798083a6b5d08e68  renew_existing.py" | sha256sum --check --quiet
mkdir -p hfout
ARDA_HF_SETUP_CLIENT_TOKEN=$(cat $HOME/arda-hf-client.c3r36508/setup-client.token) HF_TOKEN=$(cat $HOME/.cache/huggingface/token) \
docker run --rm --pull=never --read-only --cap-drop=ALL --security-opt=no-new-privileges --user $(id -u):$(id -g) -w /app --tmpfs /tmp:rw,size=32m \
 -e ARDA_HF_SETUP_CLIENT_TOKEN -e HF_TOKEN \
 --mount type=bind,src=$R/renew_existing.py,dst=/app/tools/renew_existing.py,readonly \
 --mount type=bind,src=$R/ceremony.json,dst=/ceremony.json,readonly \
 --mount type=bind,src=$R/hfout,dst=/output \
 --entrypoint python3 ghcr.io/byron2306/arda-pq-witness@sha256:02dc4bacda942f58d040cc9093174d2cd6fc84fafc098bf0263a4ff61bda99bd \
 tools/renew_existing.py hf-client --ceremony /ceremony.json --ceremony-sha256 8c3416c5a6fc7f27b03bb7d315653d794cd292aad3e520de122c72e57e9339f3 \
 --expected-key-sha256 41750e2996a98bec74bb40db35bf9f370fcdbef26c02650e029085f7abee3fe1 --out-dir /output/hf-renewal
echo rc=$?; ls -la hfout/hf-renewal
