use zeroize::Zeroize;

pub const MATRIX_N: usize = 8;
pub const KEY_SIZE: usize = 32;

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
    /// `b % 6` — так байт, похожий на шум, превращается в направление.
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

    pub fn to_byte(self) -> u8 {
        self as u8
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

    /// Сдвиг по оси с цикличным переходом через границы (mod N).
    pub fn step(&mut self, dir: Direction) {
        let n = MATRIX_N as i32;
        let mut x = self.x as i32;
        let mut y = self.y as i32;
        let mut z = self.z as i32;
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
    /// Создать матрицу из сырых байт: ровно `N³ × 32`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let total = MATRIX_N * MATRIX_N * MATRIX_N * KEY_SIZE;
        if bytes.len() < total {
            return None;
        }
        let mut cells = Vec::with_capacity(MATRIX_N * MATRIX_N * MATRIX_N);
        for chunk in bytes[..total].chunks_exact(KEY_SIZE) {
            let mut k = [0u8; KEY_SIZE];
            k.copy_from_slice(chunk);
            cells.push(k);
        }
        Some(Self { cells })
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
        for cell in self.cells.iter_mut() {
            cell.zeroize();
        }
    }
}
