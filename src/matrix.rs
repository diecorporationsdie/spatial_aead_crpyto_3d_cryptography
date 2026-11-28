use chacha20::cipher::{generic_array::GenericArray, KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use zeroize::Zeroizing;

pub const MATRIX_N: usize = 8;
pub const KEY_SIZE: usize = 32;
pub const CELLS: usize = MATRIX_N * MATRIX_N * MATRIX_N;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    Up = 0,
    Down = 1,
    Left = 2,
    Right = 3,
    Forward = 4,
    Backward = 5,
}

impl Direction {
    pub fn from_byte(b: u8) -> Self {
        match b % 6 {
            0 => Direction::Up,
            1 => Direction::Down,
            2 => Direction::Left,
            3 => Direction::Right,
            4 => Direction::Forward,
            _ => Direction::Backward,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Direction::Up => "Up",
            Direction::Down => "Down",
            Direction::Left => "Left",
            Direction::Right => "Right",
            Direction::Forward => "Forward",
            Direction::Backward => "Backward",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coord {
    pub x: u8,
    pub y: u8,
    pub z: u8,
}

impl Coord {
    pub fn new(x: u8, y: u8, z: u8) -> Self {
        let n = MATRIX_N as u8;
        Self { x: x % n, y: y % n, z: z % n }
    }

    pub fn step(&mut self, dir: Direction) {
        let n = MATRIX_N as i32;
        let (mut x, mut y, mut z) = (self.x as i32, self.y as i32, self.z as i32);
        match dir {
            Direction::Up => z = (z + 1).rem_euclid(n),
            Direction::Down => z = (z - 1).rem_euclid(n),
            Direction::Left => x = (x - 1).rem_euclid(n),
            Direction::Right => x = (x + 1).rem_euclid(n),
            Direction::Forward => y = (y + 1).rem_euclid(n),
            Direction::Backward => y = (y - 1).rem_euclid(n),
        }
        self.x = x as u8;
        self.y = y as u8;
        self.z = z as u8;
    }
}

pub struct SpatialMatrix {
    cells: Vec<[u8; KEY_SIZE]>,
}

impl SpatialMatrix {
    /// Детерминированное расширение 32-байтного master-ключа в 16 KiB
    /// матрицу через keystream ChaCha20. Константное время, без HKDF-лимитов.
    pub fn expand(master: &[u8]) -> Self {
        debug_assert!(master.len() >= KEY_SIZE);
        let mut buf = Zeroizing::new(vec![0u8; CELLS * KEY_SIZE]);
        let key = GenericArray::from_slice(&master[..KEY_SIZE]);
        let nonce = GenericArray::from_slice(&[0u8; 12]);
        let mut cipher = ChaCha20::new(key, nonce);
        cipher.apply_keystream(&mut buf[..]);

        let cells = buf
            .chunks_exact(KEY_SIZE)
            .map(|c| {
                let mut k = [0u8; KEY_SIZE];
                k.copy_from_slice(c);
                k
            })
            .collect();
        Self { cells }
    }

    #[inline]
    pub fn get(&self, c: Coord) -> &[u8; KEY_SIZE] {
        let idx = (c.z as usize) * MATRIX_N * MATRIX_N
                + (c.y as usize) * MATRIX_N
                + (c.x as usize);
        &self.cells[idx]
    }
}

impl Drop for SpatialMatrix {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for c in self.cells.iter_mut() {
            c.zeroize();
        }
    }
}