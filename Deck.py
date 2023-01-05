import random

class Deck:
    def __init__(self,N):
        self.deck = [k for k in range(1,N+1)]
        self.size =N
    def randomDeck(self,numbers):
        random.shuffle(numbers)
        self.deck = numbers[:self.size]
    