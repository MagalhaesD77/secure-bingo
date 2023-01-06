import random

class Card:
    def __init__(self,M,id):
        self.card = [k for k in range(1,M+1)]
        self.size = M
        self.id = id
    def randomCard(self,numbers):
        random.shuffle(numbers)
        self.card = numbers[:self.size]