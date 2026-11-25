#!/usr/bin/env bash
# Instala o laboratorio completo (Ubuntu 22.04/24.04, x86_64):
#   Docker, kubectl, kind, Helm -> cluster kind de 3 nos -> Tetragon + KubeArmor -> pods de teste.
# Uso:  ./instalar.sh        (roda como usuario normal; pede sudo quando precisa)
# E seguro rodar de novo: o que ja esta pronto e pulado.
set -euo pipefail
cd "$(dirname "$0")"

verde()  { echo -e "\033[32m[ok]\033[0m $*"; }
amarelo(){ echo -e "\033[33m[!!]\033[0m $*"; }
erro()   { echo -e "\033[31m[erro]\033[0m $*"; exit 1; }
passo()  { echo; echo -e "\033[1m== $* ==\033[0m"; }

[ "$EUID" -ne 0 ] || erro "Rode como usuario normal (sem sudo). O script pede sudo quando precisar."
command -v sudo >/dev/null || erro "sudo nao encontrado."

passo "1/7  Checando requisitos"
[ "$(uname -m)" = "x86_64" ] || erro "Arquitetura $(uname -m) nao suportada (precisa x86_64)."
grep -qi ubuntu /etc/os-release || amarelo "Nao e Ubuntu; os comandos de instalacao foram testados so no Ubuntu 24.04."
[ -f /sys/kernel/btf/vmlinux ] || erro "Kernel sem BTF (/sys/kernel/btf/vmlinux). Use Ubuntu 22.04+ com kernel padrao."
MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
CPUS=$(nproc)
[ "$MEM_MB" -ge 5000 ] || amarelo "Memoria ${MEM_MB} MB: recomendado 6 GB ou mais (cluster de 3 nos + dois agentes)."
[ "$CPUS" -ge 4 ] || amarelo "Apenas ${CPUS} CPU(s): recomendado 4. Vai funcionar, mas devagar."
verde "arquitetura, BTF, ${CPUS} CPU(s), ${MEM_MB} MB de RAM"

passo "2/7  BPF LSM (usado pelo bloqueio do KubeArmor e pelo gancho LSM do Tetragon)"
if grep -qw bpf /sys/kernel/security/lsm; then
  verde "BPF LSM ja esta ativo: $(cat /sys/kernel/security/lsm)"
else
  ATUAL=$(cat /sys/kernel/security/lsm)
  amarelo "BPF LSM nao esta ativo. Vou adicionar 'bpf' na linha de comando do kernel (GRUB)."
  sudo cp /etc/default/grub /etc/default/grub.bak-tetragon-lab
  sudo sed -i "s|^GRUB_CMDLINE_LINUX_DEFAULT=\"\(.*\)\"|GRUB_CMDLINE_LINUX_DEFAULT=\"\1 lsm=${ATUAL},bpf\"|" /etc/default/grub
  grep '^GRUB_CMDLINE_LINUX_DEFAULT' /etc/default/grub
  sudo update-grub 2>&1 | tail -2
  echo
  echo "Preciso reiniciar uma vez. Depois do reboot, rode  ./instalar.sh  de novo para continuar."
  read -rp "Reiniciar agora? [s/N] " r
  [[ "$r" =~ ^[sSyY]$ ]] && sudo reboot
  exit 0
fi

passo "3/7  Docker"
if command -v docker >/dev/null; then
  verde "Docker ja instalado: $(docker --version)"
else
  export DEBIAN_FRONTEND=noninteractive
  sudo apt-get update -qq
  sudo apt-get install -y -qq ca-certificates curl gnupg
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<DOCKER
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
DOCKER
  sudo apt-get update -qq
  sudo apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  sudo systemctl enable --now docker
  verde "Docker instalado: $(docker --version)"
fi
if ! docker info >/dev/null 2>&1; then
  sudo usermod -aG docker "$USER"
  if [ -z "${TETRAGON_LAB_SG:-}" ]; then
    amarelo "Adicionei $USER ao grupo docker; continuando em uma nova sessao de grupo."
    export TETRAGON_LAB_SG=1
    exec sg docker -c "$(printf '%q ' "$0" "$@")"
  fi
  erro "Sem acesso ao Docker. Saia e entre de novo na sessao (logout/login) e rode ./instalar.sh."
fi

passo "4/7  kubectl, kind e Helm"
if ! command -v kubectl >/dev/null; then
  KV=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
  curl -fsSLo /tmp/kubectl "https://dl.k8s.io/release/${KV}/bin/linux/amd64/kubectl"
  curl -fsSLo /tmp/kubectl.sha256 "https://dl.k8s.io/release/${KV}/bin/linux/amd64/kubectl.sha256"
  echo "$(cat /tmp/kubectl.sha256)  /tmp/kubectl" | sha256sum --check
  sudo install -m 0755 /tmp/kubectl /usr/local/bin/kubectl
fi
verde "kubectl: $(kubectl version --client 2>&1 | head -1)"
if ! command -v kind >/dev/null; then
  KIND_V=$(basename "$(curl -fsSIL -o /dev/null -w '%{url_effective}' https://github.com/kubernetes-sigs/kind/releases/latest)")
  curl -fsSLo /tmp/kind "https://github.com/kubernetes-sigs/kind/releases/download/${KIND_V}/kind-linux-amd64"
  curl -fsSLo /tmp/kind.sha256sum "https://github.com/kubernetes-sigs/kind/releases/download/${KIND_V}/kind-linux-amd64.sha256sum"
  ( cd /tmp && sed 's|kind-linux-amd64|kind|' kind.sha256sum | sha256sum --check )
  sudo install -m 0755 /tmp/kind /usr/local/bin/kind
fi
verde "kind: $(kind version)"
if ! command -v helm >/dev/null; then
  curl -fsSLo /tmp/get-helm-3.sh https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3
  bash /tmp/get-helm-3.sh 2>&1 | tail -2
fi
verde "helm: $(helm version --short)"

passo "5/7  Cluster kind de 3 nos (1 controle + 2 trabalho)"
if kind get clusters 2>/dev/null | grep -qx lab; then
  verde "cluster 'lab' ja existe"
else
  kind create cluster --name lab --config install/kind-lab.yaml --wait 300s
fi
kubectl config use-context kind-lab >/dev/null
kubectl get nodes

passo "6/7  Tetragon 1.7.0 e KubeArmor (pode levar varios minutos: baixa imagens)"
helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
helm repo add kubearmor https://kubearmor.github.io/charts >/dev/null 2>&1 || true
helm repo update >/dev/null
# disable-kprobe-multi: sem isso a acao Override do Tetragon falha com load_error neste kernel
helm upgrade --install tetragon cilium/tetragon --version 1.7.0 -n kube-system \
  --set 'tetragon.extraArgs.disable-kprobe-multi=true' --wait --timeout 600s 2>&1 | tail -3
kubectl rollout status -n kube-system ds/tetragon --timeout=300s
verde "Tetragon pronto"
helm upgrade --install kubearmor-operator kubearmor/kubearmor-operator -n kubearmor --create-namespace --wait --timeout 600s 2>&1 | tail -3
kubectl apply -f install/kubearmor-config.yaml
echo "esperando os agentes do KubeArmor (ate 10 min)..."
for i in $(seq 1 60); do
  ESP=$(kubectl -n kubearmor get ds -o jsonpath='{.items[0].status.desiredNumberScheduled}' 2>/dev/null || echo 0)
  PRO=$(kubectl -n kubearmor get ds -o jsonpath='{.items[0].status.numberReady}' 2>/dev/null || echo 0)
  [ "${ESP:-0}" -ge 1 ] && [ "${PRO:-0}" = "${ESP:-0}" ] && break
  sleep 10
done
kubectl -n kubearmor get pods
echo "enforcer detectado por no (deve ser 'bpf'):"
kubectl get nodes -L kubearmor.io/enforcer | awk '{print "  " $1, $NF}'

passo "7/7  Pods de teste (namespace pagamentos: pods api e outro, com o mesmo segredo)"
kubectl apply -f install/pods-de-teste.yaml
kubectl -n pagamentos wait --for=condition=Ready pod/api pod/outro --timeout=300s
kubectl -n pagamentos get pods -o wide

echo
verde "Tudo pronto."
echo "Proximo passo:  ./testar.sh        (demonstracoes guiadas)"
