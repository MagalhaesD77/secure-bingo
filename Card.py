import random

class Card:
    def __init__(self,M,id):
        self.card = [0 for k in range(M)]
        self.size = M
        self.id = id
    def randomCard(self,numbers):
        random.shuffle(numbers)
        self.card = numbers[:self.size]