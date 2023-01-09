# Grupo

Emanuel Marques: 102565\
Diogo Magalhaes: 102470\
João Mourão: 102578\
João Rodrigues:  102487

Todos os estudantes contribuíram de igual forma para a realização do projeto.


## Estrutura do trabalho

Existem 3 ficheiros python na raíz do projeto o `parea.py`, `caller.py` e `player.py`, de forma a inicializar o Bingo, tem de ser de se correr a playing area que atua como servidor `$ python3 parea.py [port]`, depois `$ python3 caller.py [port]` e `$ python3 playe.py [port]`. Lembramos que estamos a usar o Cartão de Cidadão por isso é necessário saber o PIN de autenticação e ter o leitor de cartões ligado com o carrtão de cidadão introduzido.


# Autenticação com o Cartão de cidadão

Para que um utilizador se possa conectar com a playing area, este precisa de realizar uma autenticação com o seu cartão de cidadão. Para realizar esta autenticação é feito, pelo utilizador, a extração do certificado do cartão de cidadão e este é enviado para a playing area, logo após a conexão.  
A playing area verifica então a autenticidade do certificado do cartão de cidadão, validando a suas datas de emissão e expiração, e verificando se esse certificado foi assinado por algum certificado de nossa confiança.  
Para realizar esta operação o nosso programa está a utilizar uma diversidade de certificados validadores do cartão de cidadão que se encontram disponíveis na pasta `cc_certificates` que estão a atuar como certificados intermédios e outros certificados, que são auto-assinados, que se encontram na pasta `cc_certificates/Final PEM` que são utilizados como certificados validadores (estamos a utilizar este diretório para a verificação dos certificados para não influenciar nos certificados que cada utilizador da nossa aplicação confia, se for da preferência do utilizador estes certificados finais podem ser colocados na pasta `/etc/ssl/certs` que seria a pasta original do ubuntu para armazenamento dos certificados da nossa confiança; os certificados intermédios também poderiam ir para o diretório `/etc/ssl/certs`, mas isso faria com que os certificados finais (Final PEM) deixassem de ter utilidade. Para utilizar o diretório `/etc/ssl/certs` apenas é preciso alterar no ficheiro `cryptographyc_operations/trusted_certificates.py` a variável path para o diretório desejado).  
Após a validação dos certificados, o servidor envia para o player/caller a sua public key de forma a que estes possam passar a comunicar de forma privada com todas as mensagens encriptadas.
O utilizador não está a verificar se a conexão que ele está a utilizar para se conectar à playing area é a conexão a que ele realmente se queria conectar ou um man in the middle, pois como a playing area não possui um certificado que nos possa fornecer e que possamos validar e confiar para mandar as mensagens encriptadas que só a playing area possa ler, estamos a assumir que inicialmente não existe nenhum man in the middle.


# Jogo

## Players

Para jogar como player, o primeiro passo é a realização da autenticação, que é feita de forma automática após a inserção do PIN do cartão de cidadão.  
O player que desejar entrar no jogo tem de selecionar a opção ``1`` do menu de escolhas, de forma a que o servidor saiba que ele está pronto para jogar e lhe forneça os números que irão ser utilizados durante a próxima jogada.  
Após receber os números, o player seleciona a opção ``2`` para lhe ser gerado um cartão com números aleatórios; enquanto não quiser começar a jogar, o player pode estar sempre a alterar o seu cartão.  
Para começar a jogar o player seleciona a opção ``3`` e aguarda que o caller dê inicio ao jogo.  
  
    
## Caller

O caller é algo muito semelhante ao player, mas em vez de na opção ``2`` ele criar um cartão, ele cria um deck com os números que irão sair e envia o deck de forma encriptada para o servidor.  
Após a escolha do deck, ao selecionar a opção ``3`` o jogo irá ser iniciado.  


## Procedimento

Quando o jogo começa, a playing area começa por pedir a todos os jogadores que lhe enviem os seus cartões assinados (de forma a que estes não sejam alterados) e trata de redirecionar todos os cartões para todos os jogadores e caller, de forma a que todos os utilizadores tenham informações acerca dos cartões.  
Após ter enviado os cartões, a playing area vai player a player pedir que estes baralhem e encriptem o deck com uma chave simétrica que ainda não será relevada e o retornem à playing area.  
Quando todos os players tiverem baralhado e encriptado o deck, este é enviado para todos os utilizadores.  
O servidor pede então player a player e ao caller as chaves simétricas que estes utilizaram para encriptar o deck e quando as tiver todas reunidas envia-as a todos os utilizadores para que estes possam desencriptar o deck e verificar os vencedores.  
No final, apesar de todos os jogadores também fazerem as suas verificações, o caller alerta à playing area quem foram os vencedores e esta reencaminha a mensagem para que todos os jogadores saibam quem venceu.


## Cheating

Existe uma probabilidade de cada utilizador (caller ou player) tentarem obter uma vantagem no jogo. O caller tem uma probabilidade de 10% de utilizar um cheat, fazendo com que o deck escolhido por ele tenha números repetidos, ou utilize um número que não esteja nas possibilidades fornecidas pela playing area. O player tem uma probabilidade de 10% de escolher um card com números repetidos ou de escolher um card mais pequeno que todos os outros utilizadores e uma probabilidade de 5% de após a escolha do card não enviar o card assinado por si para os outros utilizadores.
Em todas estas opções os cheaters estão a ser detetados, caso seja o caller a cheater os players irão detetar e avisar o servidor para que o jogo seja cancelado, caso seja um player a cheatar, o caller irá alertar a playing area que irá banir o jogador em causa, apesar de o jogo continuar por já estarem reunidas todas as condições.  


## Condição de vitória

Um player irá ganhar o jogo caso tenha no seu card todos os números que estão no deck escolhido pelo caller e tenha utilizado a menor quantidade de números do deck para preencher o seu cartão em relação aos outros players.
Um caller irá ganhar caso nenhum dos players consiga preencher o seu cartão com os números escolhidos por ele.  
Caso se pretenda que seja sempre um player a vencer e que a condição de vitória seja apenas a quantidade de números do deck utilizados para preencher o seu cartão (visto que todos os cartões a determinada altura acabariam por ser preenchidos), apenas é necessário alterar o tamanho do deck que o caller utiliza de 100 números para 105 números.



# Envio e serialização de mensagens

**Todas** as mensagens são cifradas e assinadas.  
O protocolo utilizado pressupõe que as mensagens estão na forma de dicionário python com uma chave `command` que indica o tipo de mensagem. Este dicionário é depois serializado em json (estamos a escolher este método de serialização por ser seguro e confiável) e toda esta mensagem é encriptada usando cifra híbrida, cria-se uma nova chave simétrica para cifrar a mensagem e cifra-se essa chave com a chave pública da playing area, assim só a playing area consegue decifrar a chave que cifrou a mensagem, uma vez que é a única entidade que possui a chave privada correspondente à sua chave pública.  
De forma a assegurar a autenticidade da mensagem enviada, o emissor assina a sua mensagem com a sua chave privada e junta esse digest à mensagem, assim, todos podem confirmar que a mensagem foi produzida por ele.

Quem lê a mensagem tem de seguir os passos inversos: deserializar a mensagem em bytes para json recebida pelo socket, comparar o digest do campo da "data" com a assinatura do campo "digest", este processo serve para confirmar que a mensagem foi criada por aquela entidade e não foi alterada durante o envio, no campo "data" existe a parte da mensagem em si e a parte da chave que cifrou essa mensagem, portanto, o recetor precisa de decifrar esta chave com a sua chave privada e dessa forma, usando a chave já decifrada, conseguirá decifrar a mensagem e ler o seu conteúdo. De acordo com o campo "command" esta mensagem terá um formato específico.

Desta forma a informação transmitida tem o seguinte aspeto:  
```{"data": {"message": message, "key": chave_simétrica_cifrada }, "digest": assinatura}```  
Sendo que os campos "message", "chave_simétrica_cifrada" e "assinatura" são apenas bytes.  
O campo da "message", depois de ser decifrado tem este formato:   
```{"command": "game", "play": true, ... }```


# Algoritmos utilizados:
## Encriptação simétrica:
**Chaves:** SHA256  
**Modo:** CBC  
**Algoritmo:** AES  

## Encriptação assimétrica:
**Chaves:** RSA    
**Algoritmo:** RSA  


<br>


## Exemplo de interação entre as entidades 
```mermaid
sequenceDiagram
    actor Caller
    participant PlayingArea
    actor Player1
    actor Player2
    Caller->>PlayingArea: Autenticação
    PlayingArea-->>Caller: Autenticação validada
    Player1->>PlayingArea: Autenticação
    PlayingArea-->>Player1: Autenticação validada
    Player2->>PlayingArea: Autenticação
    PlayingArea-->>Player2: Autenticação validada

    Player1->>PlayingArea: Give-me the available Numbers
    PlayingArea-->>Player1: Here are the Numbers
    Player2->>PlayingArea: Give-me the available Numbers
    PlayingArea-->>Player2: Here are the Numbers
    Caller->>PlayingArea: Give-me the available Numbers
    PlayingArea-->>Caller: Here are the Numbers

    Player1->>Player1: Generate new Card
    Player2->>Player2: Generate new Card
    Caller->>Caller: Generate new Deck
    Caller->>PlayingArea: Here is the encrypted Deck

    Player1->>PlayingArea: Ready to Play!
    Player2->>PlayingArea: Ready to Play!
    Caller->>PlayingArea: Starting!

    PlayingArea->>Player1: Send me your card signed
    Player1-->>PlayingArea: Here is my card signed
    PlayingArea->>Player2: Send me your card signed
    Player2-->>PlayingArea: Here is my card signed

    PlayingArea->>Player1: Here are all cards
    PlayingArea->>Player2: Here are all cards

    PlayingArea->>Player1: Here is the Deck:
    Player1-->>PlayingArea: Sending the deck back after shuffle and encryption
    PlayingArea->>Player2: Here is the Deck:
    Player2-->>PlayingArea: Sending the deck back after shuffle and encryption

    PlayingArea->>Player1: Here is the final deck
    PlayingArea->>Player2: Here is the final deck

    PlayingArea->>Caller: Here is all players cards, their signature and the final deck

    PlayingArea->>Caller: Send the key used to encrypt deck
    Caller-->>PlayingArea: Here is the key I used to encrypt the deck
    PlayingArea->>Player1: Send the key used to encrypt deck
    Player1-->>PlayingArea: Here is the key I used to encrypt the deck
    PlayingArea->>Player2: Send the key used to encrypt deck
    Player2-->>PlayingArea: Here is the key I used to encrypt the deck

    PlayingArea->>Player1: Here are all keys used to encrypt to deck
    PlayingArea->>Player2: Here are all keys used to encrypt to deck

    Player1->>PlayingArea: Caller not cheating
    Player2->>PlayingArea: Caller not cheating

    PlayingArea->>Caller: Here are all keys used to encrypt to deck

    Caller->>PlayingArea: No one is cheating

    Caller->>PlayingArea: The Winners is Player 1

    PlayingArea->>Player1: Player 1 won the game
    PlayingArea->>Player2: Player 1 won the game
    
```

