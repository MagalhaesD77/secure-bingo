import random

class Deck:
    def __init__(self,N):
        self.deck = [0 for k in range(N)]
        self.size =N
    def randomDeck(self,numbers):
        random.shuffle(numbers)
        self.deck = numbers[:self.size]
    