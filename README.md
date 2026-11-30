# 🐟 AquaFeed - Portal Web

Sistema web desenvolvido em Python (Flask + SQLite) para receber e exibir dados enviados por um dispositivo embarcado de alimentação de peixes via requisições HTTP POST.

## Funcionalidades
- Autenticação por e-mail e senha (usuário web e dispositivo embarcado).
- Exibição do horário da última alimentação e alerta de nível baixo do reservatório.
- Galeria com as 3 fotos enviadas pelo dispositivo.
- Histórico das 3 últimas alimentações e horário da próxima alimentação.
- Atualização automática do painel a cada 30 segundos.

## Como executar localmente
```bash
pip install -r requirements.txt
python app.py
