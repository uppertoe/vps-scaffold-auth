package breakglass

import "testing"

// The card's PDF and its QR code's PNG, as the admin pages render them: an A5
// card with a logo and a stripe, and the QR at 1,024 pixels (codeImage). Run
// with -benchmem; docs/benchmarks.md records the results.

func benchCard(b *testing.B) Card {
	return Card{Location: "Theatre 4 anaesthetic bay", App: "Notebook", QR: "https://auth.example.com/break/0123456789abcdefghijklmnopqrstuv",
		Design: Design{Size: "A5", Stripe: true, Logo: testLogo(b), LogoType: "image/png", LogoMode: LogoWhite}}
}

func BenchmarkCardPDF(b *testing.B) {
	c := benchCard(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.PDF(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCardQRPNG(b *testing.B) {
	c := benchCard(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := QRPNG(c.QR, 1024); err != nil {
			b.Fatal(err)
		}
	}
}
