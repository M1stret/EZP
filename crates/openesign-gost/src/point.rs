//! Арифметика точек в аффинных координатах.
//!
//! Реализация намеренно простая (double-and-add, инверсия на каждое сложение):
//! приоритет — читаемость и сверяемость с RFC, а не скорость. Подпись одного
//! документа занимает миллисекунды, чего с запасом хватает.
//!
//! Бесконечно удалённая точка представляется как `None`.
//!
//! **Об отказоустойчивости к сторонним каналам:** ни `BigUint`, ни инверсия
//! через малую теорему Ферма не constant-time; кэш-атаки и атаки по времени
//! теоретически возможны в общей памяти. Крейт — УНЭП-класс; для УКЭП нужен
//! сертифицированный носитель (PKCS#11). См. отчёт ЗАДАЧИ 1, §7.

use crate::params::Ctx;
use num_bigint::BigUint;

/// Точка кривой в аффинных координатах.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Point {
    pub x: BigUint,
    pub y: BigUint,
}

impl Point {
    /// Точка лежит на кривой `y² = x³ + a·x + b (mod p)`.
    pub fn on_curve(&self, ctx: &Ctx) -> bool {
        let lhs = ctx.fmul(&self.y, &self.y);

        let x2 = ctx.fmul(&self.x, &self.x);
        let x3 = ctx.fmul(&x2, &self.x);
        let ax = ctx.fmul(&ctx.a, &self.x);
        let rhs = ctx.fadd(&ctx.fadd(&x3, &ax), &ctx.b);

        lhs == rhs
    }
}

/// Сложение точек, включая особые случаи (`P + (−P) = ∞`).
pub(crate) fn add(p: Option<Point>, q: Option<Point>, ctx: &Ctx) -> Option<Point> {
    let (p, q) = match (p, q) {
        (None, q) => return q,
        (p, None) => return p,
        (Some(p), Some(q)) => (p, q),
    };

    // Одинаковая абсцисса: либо удвоение, либо взаимно обратные точки.
    if p.x == q.x {
        return if p.y == q.y {
            double(Some(p), ctx)
        } else {
            None
        };
    }

    // λ = (y₂ − y₁) / (x₂ − x₁)
    let dy = ctx.fsub(&q.y, &p.y);
    let dx = ctx.fsub(&q.x, &p.x);
    let lambda = ctx.fmul(&dy, &ctx.finv(&dx));

    // x₃ = λ² − x₁ − x₂
    let x3 = ctx.fsub(&ctx.fsub(&ctx.fmul(&lambda, &lambda), &p.x), &q.x);

    // y₃ = λ·(x₁ − x₃) − y₁
    let y3 = ctx.fsub(&ctx.fmul(&lambda, &ctx.fsub(&p.x, &x3)), &p.y);

    Some(Point { x: x3, y: y3 })
}

/// Удвоение точки; `2·P = ∞`, если `y = 0`.
pub(crate) fn double(p: Option<Point>, ctx: &Ctx) -> Option<Point> {
    let p = p?;

    let zero = BigUint::from(0u32);
    if p.y == zero {
        return None;
    }

    // λ = (3x² + a) / 2y
    let x2 = ctx.fmul(&p.x, &p.x);
    let three_x2 = ctx.fadd(&ctx.fadd(&x2, &x2), &x2);
    let num = ctx.fadd(&three_x2, &ctx.a);
    let den = ctx.fadd(&p.y, &p.y);
    let lambda = ctx.fmul(&num, &ctx.finv(&den));

    // x₃ = λ² − 2x
    let x3 = ctx.fsub(&ctx.fsub(&ctx.fmul(&lambda, &lambda), &p.x), &p.x);

    // y₃ = λ·(x − x₃) − y
    let y3 = ctx.fsub(&ctx.fmul(&lambda, &ctx.fsub(&p.x, &x3)), &p.y);

    Some(Point { x: x3, y: y3 })
}

/// `k·P` (double-and-add от старшего бита).
pub(crate) fn mul(k: &BigUint, p: &Point, ctx: &Ctx) -> Option<Point> {
    let mut acc: Option<Point> = None;
    let bits = k.bits();
    for i in (0..bits).rev() {
        acc = double(acc, ctx);
        if k.bit(i) {
            acc = add(acc, Some(p.clone()), ctx);
        }
    }
    acc
}

/// Точка бесконечно удалённая? (`None` — да.)
pub(crate) fn is_infinity(p: Option<Point>) -> bool {
    p.is_none()
}
