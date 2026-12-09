#[derive(Clone, Copy, Debug)]
pub(super) struct Point {
    pub(super) x: f32,
    pub(super) y: f32,
}

pub(super) fn pixel(pixels: &[u8], width: usize, x: usize, y: usize) -> u8 {
    pixels[y * width + x]
}

pub(super) fn distance(left: Point, right: Point) -> f32 {
    let dx = left.x - right.x;
    let dy = left.y - right.y;
    (dx * dx + dy * dy).sqrt()
}

pub(super) fn average(points: &[Point]) -> Point {
    let n = points.len() as f32;
    Point {
        x: points.iter().map(|point| point.x).sum::<f32>() / n,
        y: points.iter().map(|point| point.y).sum::<f32>() / n,
    }
}

pub(super) struct Affine {
    pub(super) a: f32,
    pub(super) b: f32,
    pub(super) c: f32,
    pub(super) d: f32,
    pub(super) e: f32,
    pub(super) f: f32,
}

pub(super) fn affine_from(module: [(f32, f32); 3], image: [Point; 3]) -> Option<Affine> {
    let xs = solve3(
        [
            [module[0].0, module[0].1, 1.0],
            [module[1].0, module[1].1, 1.0],
            [module[2].0, module[2].1, 1.0],
        ],
        [image[0].x, image[1].x, image[2].x],
    )?;
    let ys = solve3(
        [
            [module[0].0, module[0].1, 1.0],
            [module[1].0, module[1].1, 1.0],
            [module[2].0, module[2].1, 1.0],
        ],
        [image[0].y, image[1].y, image[2].y],
    )?;
    Some(Affine {
        a: xs[0],
        b: xs[1],
        c: xs[2],
        d: ys[0],
        e: ys[1],
        f: ys[2],
    })
}

pub(super) fn apply(affine: &Affine, x: f32, y: f32) -> (f32, f32) {
    (
        affine.a * x + affine.b * y + affine.c,
        affine.d * x + affine.e * y + affine.f,
    )
}

pub(super) fn solve3(mut matrix: [[f32; 3]; 3], mut value: [f32; 3]) -> Option<[f32; 3]> {
    for col in 0..3 {
        let mut pivot = col;
        for row in col + 1..3 {
            if matrix[row][col].abs() > matrix[pivot][col].abs() {
                pivot = row;
            }
        }
        if matrix[pivot][col].abs() < 1e-6 {
            return None;
        }
        matrix.swap(col, pivot);
        value.swap(col, pivot);
        let scale = matrix[col][col];
        for cell in &mut matrix[col] {
            *cell /= scale;
        }
        value[col] /= scale;
        let pivot_row = matrix[col];
        for row in 0..3 {
            if row == col {
                continue;
            }
            let factor = matrix[row][col];
            for (cell, pivot_cell) in matrix[row].iter_mut().zip(pivot_row) {
                *cell -= factor * pivot_cell;
            }
            value[row] -= factor * value[col];
        }
    }
    Some(value)
}
