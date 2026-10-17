import unittest
from catalog import count_collisions


class CollisionContracts(unittest.TestCase):
    def test_empty(self):self.assertEqual(count_collisions([]),0)
    def test_unique(self):self.assertEqual(count_collisions([1,2,3]),3)
    def test_repeated(self):self.assertEqual(count_collisions([1,1,2]),5)
    def test_all_equal(self):self.assertEqual(count_collisions([4,4,4,4]),16)
    def test_negative_ids(self):self.assertEqual(count_collisions([-1,-1,0]),5)


if __name__=="__main__":unittest.main()
