<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logos/logo-light.svg">
    <img src="assets/logos/logo.svg" alt="Rustmin VPN" width="360">
  </picture>
</p>

[![Versão](https://img.shields.io/github/v/release/Pedrodroks34/rustmin-vpn?label=release)](https://github.com/Pedrodroks34/rustmin-vpn/releases/latest)
[![CI](https://github.com/Pedrodroks34/rustmin-vpn/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Pedrodroks34/rustmin-vpn/actions/workflows/ci.yml)
[![Licença: GPL-3.0](https://img.shields.io/github/license/Pedrodroks34/rustmin-vpn?label=license)](LICENSE)

[English](README.md) | **Português**

# Rustmin VPN

Um cliente nativo e não oficial para Linux, compatível com o Radmin VPN, escrito em Rust.

O Rustmin VPN é um projeto independente. Não é feito, endossado nem suportado pela Famatech. O Radmin VPN é um produto da Famatech. O nome aparece aqui só para descrever a compatibilidade.

## Situação

A versão atual é a 1.2.0. O [registro de mudanças](CHANGELOG.md) diz o que mudou. Os pacotes estão na [página de releases](https://github.com/Pedrodroks34/rustmin-vpn/releases), ou você pode compilá-los a partir do código.

O número da versão não é uma promessa de segurança nem de estabilidade a longo prazo. **Nenhuma pessoa independente auditou o programa.** A criptografia passou por uma revisão do código só com ajuda de IA, e não houve teste de várias horas com estes programas.

Ele funciona com o serviço oficial e com o cliente oficial para Windows nos testes descritos em [Validation](docs/VALIDATION.md). Leia as [limitações conhecidas](#limitações-conhecidas) antes de usar.

## O que funciona

Estas funções foram confirmadas com o serviço oficial e com o cliente oficial para Windows:

- fazer login, entrar em redes e sair delas, também em mais de uma ao mesmo tempo;
- conexões diretas por TCP e por UDP com ENET;
- conexões pelo relay do serviço oficial;
- tráfego IPv4 e IPv6 por uma interface de rede virtual;
- o chat de cada rede e as conversas privadas, com respostas, alterações e exclusões;
- administração de uma rede: aceitar pedidos de entrada, remover, silenciar e promover membros, mudar os ajustes e a senha.

O programa também tem:

- uma busca de redes públicas. Ela funciona com o serviço oficial;
- um [firewall para a VPN](docs/USER_GUIDE.md#network-firewall), para IPv4 e IPv6. Em uma instalação nova, os membros das suas redes não conseguem abrir conexões com o seu computador até você permitir;
- um serviço em segundo plano que roda sem root e com uma única capability do sistema;
- uma interface gráfica com um modo Completo e um Compacto, ícone na bandeja e sete temas;
- uma linha de comando para o controle básico;
- recuperação automática depois de uma conexão perdida. Ela foi testada com falhas simuladas e com reinícios do serviço e do cliente oficial para Windows.

## Imagens

![Modo Completo com a lista de redes e os detalhes de um peer](docs/images/full-mode.png)

![Modo Compacto com a lista de redes](docs/images/compact-mode.png)

## Ambiente suportado

| Item | Testado |
|---|---|
| Processador | x86_64. Também há pacotes para arm64 (aarch64), ainda não usados em um desktop real |
| Sistema | Arch Linux, CachyOS, Debian 12 e 13, Ubuntu 24.04 e 26.04, Fedora 44 e 45, todos com systemd |
| Desktop | KDE Plasma e GNOME em Wayland, e Xfce em X11. Outros desktops, compositores Wayland e gerenciadores de janelas não foram testados |
| Idioma da interface | inglês (padrão) e português do Brasil |

[Validation](docs/VALIDATION.md#distributions) diz o que foi testado em cada sistema.

## Instalação

A [página de releases](https://github.com/Pedrodroks34/rustmin-vpn/releases) tem pacotes para Arch Linux, Debian, Ubuntu e Fedora, e um arquivo portátil para outros sistemas com systemd. Por exemplo, no Debian ou no Ubuntu, na pasta do download:

```sh
sha256sum --ignore-missing -c SHA256SUMS
sudo apt install ./rustmin-vpn_*_amd64.deb
```

Você também pode [compilar um pacote](docs/INSTALLATION.md#build-a-package).

Os comandos são `rustmin` e `rustmin-gui`. Veja [Installation](docs/INSTALLATION.md) para os outros sistemas, os requisitos, as atualizações, a remoção e a troca do pacote mais antigo `radmin-vpn-linux`.

## Primeiros passos

1. Dê acesso ao seu usuário: `sudo usermod -aG rustmin-vpn "$USER"`. Depois encerre a sessão e entre de novo.
2. Inicie o serviço: `sudo systemctl start rustmin-vpn.service`
3. Abra o Rustmin VPN pelo menu de aplicativos.
4. Ligue a VPN, escolha **Join** e digite o nome e a senha.
5. Os membros que estão online conectam sozinhos.
6. Se você hospeda um jogo ou compartilha algo, abra as portas em **Settings**, **Network firewall**.

A interface começa em inglês. Para usar em português, abra **Settings** e depois **Interface language**.

Se o serviço falhar cinco vezes em um minuto, o systemd para de tentar. Veja [Troubleshooting](docs/TROUBLESHOOTING.md#the-service-does-not-start).

## Limitações conhecidas

- **A criptografia e o login no serviço oficial passaram por uma revisão do código só com ajuda de IA. Nenhum criptógrafo humano os revisou.** O protocolo também tem [fraquezas conhecidas](docs/SECURITY.md#known-limits) que este cliente não consegue eliminar.
- Não há kill switch. Quando a VPN cai, os programas podem usar outro caminho de rede.
- As senhas das redes ficam só na memória. Você precisa delas só para entrar em uma rede.
- O UFW e o firewalld também filtram a VPN, e este programa nunca os altera. Quando um deles está ativo, os ajustes mostram o comando que libera a VPN. Isso foi testado com o UFW, não com o firewalld.
- A denúncia de uma mensagem do chat foi testada só com um servidor simulado, porque uma denúncia de teste chegaria às pessoas que analisam as reais.
- Um ping IPv6 ficou sem resposta logo depois que um membro foi aceito. Não aconteceu de novo, e a causa não é conhecida.
- Uma rede pública foi encontrada e listada, mas não usada com tráfego.
- Estas funções do cliente oficial faltam: controle remoto com o Radmin Viewer e o Radmin Server, proxy, atualização automática e o aviso de que alguém está digitando.
- Jogos e outros programas quase não foram testados.
- Não houve teste de várias horas com estes programas. O mais longo registrado, com um pacote mais antigo, levou cerca de três horas, só por TCP direto.
- Os pacotes não são assinados. O `SHA256SUMS` detecta um download danificado, mas não prova quem fez o arquivo.

## Documentação

Estes documentos estão em inglês.

| Documento | Conteúdo |
|---|---|
| [User guide](docs/USER_GUIDE.md) | uso no dia a dia |
| [Installation](docs/INSTALLATION.md) | compilar, instalar, atualizar, remover |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | problemas comuns |
| [Architecture](docs/ARCHITECTURE.md) | como as partes funcionam juntas |
| [Protocol](docs/PROTOCOL.md) | o que se sabe do protocolo de rede |
| [Security model](docs/SECURITY.md) | modelo de ameaças, regras e limites |
| [Validation](docs/VALIDATION.md) | o que foi testado e o que não foi |
| [Development](docs/DEVELOPMENT.md) | compilação, testes e convenções |

## Contribuir

Leia [CONTRIBUTING.md](CONTRIBUTING.md) e o [código de conduta](CODE_OF_CONDUCT.md). Para perguntas, veja [SUPPORT.md](SUPPORT.md). As mudanças estão em [CHANGELOG.md](CHANGELOG.md).

Não relate uma vulnerabilidade em uma issue pública. Siga a [política de segurança](SECURITY.md).

## Licença

GPL-3.0-only. O texto está no arquivo `LICENSE`. Os programas contêm crates Rust de outros autores, por exemplo o [Slint](https://slint.dev), usado sob a GPL. Cada pacote tem a lista com as licenças em `THIRD_PARTY_LICENSES.txt`.

Partes do código vêm de uma versão anterior deste projeto sob a licença MIT. O arquivo `NOTICE` tem esse texto e precisa acompanhar toda cópia.

## Aviso

O programa vem sem nenhuma garantia. O serviço oficial pode mudar a qualquer momento, e o cliente pode então parar de funcionar. Você é responsável por respeitar os termos dos serviços que usa e a lei do lugar onde vive.
