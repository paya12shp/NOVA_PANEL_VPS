# NOVA_PANEL_VPS
to download nova panel paste this to your vps 
bash -c 'set -euo pipefail; apt-get update; apt-get install -y curl tar; D=$(mktemp -d); cd "$D"; curl -fL https://github.com/paya12shp/NOVA_PANEL_VPS/archive/refs/heads/main.tar.gz | tar -xz --strip-components=1; bash install.sh'
or download scp and after the install scp download the full nova panel file and set it to /opt/
to download nova_panel 
cd /opt/nova_panel/

unzip nova-panel.zip && cd nova-panel && bash install.sh 

and wait and after the setup your nova panel is ready
