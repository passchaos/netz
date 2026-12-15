//! Row-major Gaussian elimination over GF(256).
const gf = @import("gf256.zig");
pub fn invert(input: []u8, output: []u8, size: usize) error{SingularMatrix}!void {
    @memset(output, 0);
    for (0..size) |r| output[r * size + r] = 1;
    for (0..size) |column| {
        if (input[column * size + column] == 0) {
            var swap = column + 1;
            while (swap < size and input[swap * size + column] == 0) : (swap += 1) {}
            if (swap == size) return error.SingularMatrix;
            for (0..size) |i| {
                const a = input[column * size + i];
                input[column * size + i] = input[swap * size + i];
                input[swap * size + i] = a;
                const b = output[column * size + i];
                output[column * size + i] = output[swap * size + i];
                output[swap * size + i] = b;
            }
        }
        const scale = gf.inverse(input[column * size + column]);
        for (0..size) |i| {
            input[column * size + i] = gf.mul(input[column * size + i], scale);
            output[column * size + i] = gf.mul(output[column * size + i], scale);
        }
        for (0..size) |row| {
            if (row == column) continue;
            const factor = input[row * size + column];
            if (factor == 0) continue;
            gf.addMul(factor, input[column * size ..][0..size], input[row * size ..][0..size]);
            gf.addMul(factor, output[column * size ..][0..size], output[row * size ..][0..size]);
        }
    }
}
