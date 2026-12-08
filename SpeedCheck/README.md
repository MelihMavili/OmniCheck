# SQL Performance Tester  - Veritabanı Stres Testi ve Yönetim Aracı

Bu depo, SQL Master Suite uygulamasının resmi sürüm ve aktif geliştirme süreçlerini barındırmaktadır. Sistem, SQL Server veritabanları üzerinde kapsamlı yönetim, şema analizi, performans izleme ve çoklu iş parçacığı (multi-threading) mimarisiyle yapılandırılmış yük (stres) testleri gerçekleştirmek amacıyla tasarlanmıştır.

## Sistem Gereksinimleri

Uygulamanın tam kapasiteyle ve stabil çalışabilmesi için tek gereksinim:
* **İşletim Sistemi:** Windows (10/11 veya Server mimarileri).

## Kurulum ve Çalıştırma Yönergeleri

Uygulama, son kullanıcı deneyimini optimize etmek amacıyla derlenmiş ve taşınabilir (portable) bir yapıda sunulmaktadır. Herhangi bir derleyici veya programlama dili altyapısı kurmanıza gerek yoktur.

1. Depodaki `dist/` dizini altında yer alan **`SQL-Performance-Tester`** isimli klasörü sisteminize indirin.
2. Klasör içerisindeki **`SQL-Performance-Tester.exe`** yürütülebilir (executable) dosyasına çift tıklayarak sistemi başlatın.

## Sistem Modülleri ve Mimari Özellikler

Uygulama, kurumsal veritabanı analiz ihtiyaçlarını karşılamak üzere entegre modüllerden oluşmaktadır:

### 1. Dinamik Keşif ve Şema Çözümleme
SQL Server üzerine kurulan güvenli bağlantının (SQLAlchemy & PyODBC) ardından, sistem mevcut veritabanlarını otomatik olarak tespit eder. Seçilen veritabanının tablo ve sütun mimarisi saniyeler içerisinde taranarak sistem belleğine aktarılır ve operasyonel duruma getirilir.

### 2. Yük Testi (Stress Test) ve Sorgu Motoru
Sistem, belirlenen iş parçacığı (thread) sayısına göre veritabanı üzerinde eşzamanlı ve yoğun bir stres testi simüle eder. Testler, şema üzerinden algoritmik olarak üretilen sorgularla (SELECT, INSERT, UPDATE) veya kullanıcı tarafından sisteme tanımlanan özel T-SQL komutlarıyla yürütülebilir. Execution plan performansını ölçmek amacıyla "Parameter Sniffing" zehirleme manipülasyonu desteklenmektedir.

### 3. Canlı Performans İzleme ve Darboğaz (Bottleneck) Analizi
* **TPS (Saniyedeki İşlem):** Sunucuya iletilen sorgu yükü ve çalışma süreleri milisaniye (ms) hassasiyetinde canlı olarak izlenir.
* **Kuyruk (Wait) ve Kilitlenme (Blocking) Yönetimi:** LCK_M_X, PAGEIOLATCH_SH gibi bekleme türleri ve bu beklemelere yol açan SPID değerleri anlık olarak tespit edilir. 
* **Oturum Sonlandırma:** Sistem performansını kritik seviyede etkileyen veya kilitlenmeye sebep olan oturumlar (SPID) arayüz üzerinden `KILL` komutuyla doğrudan sonlandırılabilir.

### 4. Excel Raporlama Entegrasyonu
Kullanıcı tarafından belirlenen milisaniye eşiğinin (örn: >300ms) üzerinde tamamlanan yavaş sorgular; çağrı zamanı, çalışma süresi, çağrı tipi ve tam T-SQL metni ile birlikte denetim süreçlerinde kullanılmak üzere `.xlsx` formatında dışa aktarılır.

---

## Geliştirme Politikası ve Katkı Süreci

Bu proje, açık kaynak topluluğunun katkılarına ve kolektif geliştirmeye açıktır. Kaynak kod düzeyinde (Python) projeye katkı sağlamak isteyen geliştiriciler için iş akışı şu şekildedir:

1. Depoyu kendi çalışma alanınıza kopyalayın (*Fork*).
2. Geliştirmeyi planladığınız özellik için yeni bir çalışma dalı oluşturun (`git checkout -b feature/YeniOzellik`).
3. Kodlama süreçlerinizi tamamladıktan sonra değişikliklerinizi açıklayıcı bir mesajla kaydedin (`git commit -m 'Özellik: Canlı monitör performansı artırıldı'`).
4. Çalışmanızı kendi deponuza yükleyin (`git push origin feature/YeniOzellik`).
5. Kodlarınızın ana projeye entegre edilmesi için bir Birleştirme Talebi (*Pull Request - PR*) oluşturun.

Gönderilen tüm *Pull Request* talepleri, kod kalitesi ve güvenlik standartları açısından incelendikten sonra ana projeye dahil edilecektir.

## Destek ve İletişim

* **Talep ve Öneriler:** Karşılaştığınız teknik aksaklıkları bildirmek veya yeni modül önerilerinde bulunmak için [GitHub Issues](https://github.com/MelihMavili/SQL-Stress-Test/issues) sekmesi üzerinden kayıt açabilirsiniz.
* **Kullanıcı Destek:** Operasyonel sorunlar veya uygulama kullanımıyla ilgili sorularınız için StackOverflow platformunda detayları belirterek destek arayabilirsiniz.

## Güvenlik Politikası ve Zafiyet Bildirimi

Proje altyapısında veya veritabanı bağlantı mimarisinde keşfettiğiniz olası güvenlik zafiyetlerini lütfen kamuya açık Issues sekmesi yerine, doğrudan geliştirici e-posta adresi üzerinden gizlilik prensiplerine bağlı kalarak bildiriniz. Kritik güvenlik bildirimlerine en kısa sürede dönüş sağlanacaktır.

---
**Geliştirici ve Proje Yöneticisi:** Melih Mavili
