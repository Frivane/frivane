use std::sync::OnceLock;

struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf() -> &'static Gf {
    static GF: OnceLock<Gf> = OnceLock::new();
    GF.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut value = 1u16;
        for (i, slot) in exp.iter_mut().enumerate().take(255) {
            *slot = value as u8;
            log[value as usize] = i as u8;
            value <<= 1;
            if value >= 256 {
                value ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Gf { exp, log }
    })
}

fn mul(left: u8, right: u8) -> u8 {
    if left == 0 || right == 0 {
        return 0;
    }
    let table = gf();
    table.exp[table.log[left as usize] as usize + table.log[right as usize] as usize]
}

fn inv(value: u8) -> u8 {
    let table = gf();
    table.exp[255 - table.log[value as usize] as usize]
}

#[cfg(test)]
fn rs_generator(nsym: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    for i in 0..nsym {
        poly = poly_mul(&poly, &[1, gf().exp[i]]);
    }
    poly
}

#[cfg(test)]
fn poly_mul(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; left.len() + right.len() - 1];
    for (i, a) in left.iter().enumerate() {
        for (j, b) in right.iter().enumerate() {
            out[i + j] ^= mul(*a, *b);
        }
    }
    out
}

#[cfg(test)]
pub(super) fn rs_encode(data: &[u8], nsym: usize) -> Vec<u8> {
    let gen = rs_generator(nsym);
    let mut out = vec![0u8; data.len() + gen.len() - 1];
    out[..data.len()].copy_from_slice(data);
    for i in 0..data.len() {
        let coef = out[i];
        if coef == 0 {
            continue;
        }
        for j in 1..gen.len() {
            out[i + j] ^= mul(gen[j], coef);
        }
    }
    out[data.len()..].to_vec()
}

fn eval_poly(poly: &[u8], x: u8) -> u8 {
    let mut value = 0u8;
    for coef in poly {
        value = mul(value, x) ^ coef;
    }
    value
}

pub(super) fn rs_correct(msg: &mut [u8], nsym: usize) -> bool {
    let synd: Vec<u8> = (0..nsym).map(|i| eval_poly(msg, gf().exp[i])).collect();
    if synd.iter().all(|value| *value == 0) {
        return true;
    }
    let sigma = berlekamp(&synd);
    let degree = sigma.iter().rposition(|coef| *coef != 0).unwrap_or(0);
    if degree == 0 || degree > nsym / 2 {
        return false;
    }
    let mut positions = Vec::new();
    for position in 0..msg.len() {
        let from_end = msg.len() - 1 - position;
        let root = alpha_pow_neg(from_end);
        if eval_low(&sigma, root) == 0 {
            positions.push(position);
        }
    }
    if positions.len() != degree {
        return false;
    }
    let omega = omega_low(&synd, &sigma);
    let deriv = derivative_low(&sigma);
    for position in positions {
        let from_end = msg.len() - 1 - position;
        let x_inv = alpha_pow_neg(from_end);
        let slope = eval_low(&deriv, x_inv);
        if slope == 0 {
            return false;
        }
        let x = if from_end.is_multiple_of(255) {
            1
        } else {
            gf().exp[from_end % 255]
        };
        let magnitude = mul(mul(eval_low(&omega, x_inv), x), inv(slope));
        msg[position] ^= magnitude;
    }
    (0..nsym).all(|i| eval_poly(msg, gf().exp[i]) == 0)
}

fn alpha_pow_neg(exp: usize) -> u8 {
    if exp.is_multiple_of(255) {
        1
    } else {
        gf().exp[255 - (exp % 255)]
    }
}

fn eval_low(poly: &[u8], x: u8) -> u8 {
    let mut value = 0u8;
    let mut power = 1u8;
    for coef in poly {
        value ^= mul(*coef, power);
        power = mul(power, x);
    }
    value
}

fn derivative_low(sigma: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; sigma.len().saturating_sub(1)];
    let mut index = 1usize;
    while index < sigma.len() {
        out[index - 1] = sigma[index];
        index += 2;
    }
    out
}

fn omega_low(synd: &[u8], sigma: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; synd.len()];
    for i in 0..synd.len() {
        for j in 0..=i {
            if j < sigma.len() {
                out[i] ^= mul(sigma[j], synd[i - j]);
            }
        }
    }
    out
}

fn berlekamp(synd: &[u8]) -> Vec<u8> {
    let nsym = synd.len();
    let mut locator = vec![0u8; nsym + 1];
    let mut previous = vec![0u8; nsym + 1];
    locator[0] = 1;
    previous[0] = 1;
    let mut length = 0usize;
    let mut shift = 1usize;
    let mut previous_delta = 1u8;
    for n in 0..nsym {
        let mut delta = synd[n];
        for i in 1..=length {
            delta ^= mul(locator[i], synd[n - i]);
        }
        if delta == 0 {
            shift += 1;
            continue;
        }
        let scale = mul(delta, inv(previous_delta));
        if 2 * length <= n {
            let saved = locator.clone();
            for i in 0..previous.len() {
                if i + shift < locator.len() {
                    locator[i + shift] ^= mul(scale, previous[i]);
                }
            }
            length = n + 1 - length;
            previous = saved;
            previous_delta = delta;
            shift = 1;
        } else {
            for i in 0..previous.len() {
                if i + shift < locator.len() {
                    locator[i + shift] ^= mul(scale, previous[i]);
                }
            }
            shift += 1;
        }
    }
    while locator.last() == Some(&0) && locator.len() > 1 {
        locator.pop();
    }
    locator
}
