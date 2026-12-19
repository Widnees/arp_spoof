# Maintainer: arp_spoof contributors
pkgname=arp_spoof-git
pkgver=r0.1.0
pkgrel=1
pkgdesc="Authorized-lab ARP/NDP spoofing and fast LAN discovery tool for Linux"
arch=('x86_64')
url="https://github.com/Widnees/arp_spoof"
license=('MIT' 'Apache-2.0')
depends=('glibc')
optdepends=('iproute2: tc for bandwidth priority mode (mode 4)')
makedepends=('rust')
provides=('arp_spoof')
conflicts=('arp_spoof')
source=("$pkgname::git+$url.git")
sha256sums=('SKIP')

pkgver() {
  cd "$pkgname"
  printf 'r%s.%s' "$(git rev-list --count HEAD)" "$(git rev-parse --short HEAD)"
}

# CachyOS/Arch notu: Varsayılan derleme taşınabilir x86-64 hedefler.
# Yerel makinede daha hızlı ikili için: RUSTFLAGS="-C target-cpu=native" (veya CachyOS
# x86-64-v3/v4 depolarına uygun olarak "-C target-cpu=x86-64-v3") eklenebilir.
build() {
  cd "$pkgname"
  cargo build --release --locked
}

check() {
  cd "$pkgname"
  cargo test --locked
}

package() {
  cd "$pkgname"
  install -Dm755 target/release/arp_spoof "$pkgdir/usr/bin/arp_spoof"
  install -Dm644 LICENSE-MIT "$pkgdir/usr/share/licenses/$pkgname/LICENSE-MIT"
  install -Dm644 LICENSE-APACHE "$pkgdir/usr/share/licenses/$pkgname/LICENSE-APACHE"
  install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
}
