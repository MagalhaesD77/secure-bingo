from Deck import Deck
from Card  import Card
def main():
    numbers = [k for k in range(110)]
    deck = Deck(100)
    deck.randomDeck(numbers)
    card = Card(25,1)
    card.randomCard(numbers)
    i=0
    while(True):
        if win(deck.deck,card.card):
            print(deck.deck)
            print("\n\n")
            print(card.card)
            print(i+1)
            break
        else :
            card.randomCard(numbers)
            i+=1


def win(deck,card):
    return all([k in deck for k in card])

if __name__ == "__main__":
    main()
