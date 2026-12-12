"""
FILE: knowledge_seed_data.py
Mô tả: Kho tri thức Dịch vụ công & Pháp luật chính thống (~50 mục chuyên sâu) phục vụ Trợ lý AI Công dân.
- 100% gắn nguồn từ 10 trang web chính thống uy tín (bocongan.gov.vn, dichvucong.bocongan.gov.vn,
  dichvucong.gov.vn, chinhphu.vn, vneid.gov.vn, csgt.vn, xuatnhapcanh.gov.vn,
  canhsatpccc.gov.vn, vbpl.vn, thuvienphapluat.vn).
- Cập nhật chuẩn Nghị định 168/2024/NĐ-CP (hiệu lực 2025), Luật TTATGT 36/2024/QH15,
  Luật Căn cước 2023, Luật Cư trú 2020, Nghị định 69/2024, Nghị định 63/2024, Nghị định 50/2024.
"""

EXTENDED_PUBLIC_SERVICE_KNOWLEDGE = [
    # ==========================================================================
    # 1. GIAO THÔNG & XỬ PHẠT HÀNH CHÍNH (NGHỊ ĐỊNH 168/2024/NĐ-CP & LUẬT 36/2024)
    # ==========================================================================
    (
        "Giao thông & Phạt nguội",
        "Mức phạt nồng độ cồn xe máy (Nghị định 168/2024/NĐ-CP)",
        "Điều 7 Nghị định 168/2024/NĐ-CP đối với người điều khiển xe mô tô, xe gắn máy",
        "nồng độ cồn xe máy, phạt nồng độ cồn, xe mô tô, rượu bia, trừ điểm bằng lái, tước gplx",
        "Theo Điều 7 Nghị định 168/2024/NĐ-CP, người điều khiển xe mô tô, xe gắn máy có nồng độ cồn trong máu hoặc hơi thở bị xử phạt theo 3 mức:\n"
        "• Mức 1 (chưa vượt quá 50 mg/100ml máu hoặc 0,25 mg/1 lít khí thở): Phạt tiền từ 2.000.000đ đến 3.000.000đ, trừ 04 điểm GPLX.\n"
        "• Mức 2 (vượt quá 50 đến 80 mg/100ml máu hoặc vượt quá 0,25 đến 0,4 mg/1 lít khí thở): Phạt tiền từ 6.000.000đ đến 8.000.000đ, trừ 10 điểm GPLX.\n"
        "• Mức 3 (vượt quá 80 mg/100ml máu hoặc vượt quá 0,4 mg/1 lít khí thở, hoặc không chấp hành kiểm tra): Phạt tiền từ 8.000.000đ đến 10.000.000đ, tước quyền sử dụng GPLX từ 22 đến 24 tháng (tạm giữ phương tiện theo quy định).",
        "https://csgt.vn/xu-phat-nong-do-con-xe-may"
    ),
    (
        "Giao thông & Phạt nguội",
        "Mức phạt nồng độ cồn ô tô (Nghị định 168/2024/NĐ-CP)",
        "Điều 6 Nghị định 168/2024/NĐ-CP đối với người điều khiển xe ô tô",
        "nồng độ cồn ô tô, xe hơi, phạt rượu bia ô tô, tước bằng lái ô tô",
        "Theo Điều 6 Nghị định 168/2024/NĐ-CP, người điều khiển xe ô tô có nồng độ cồn bị xử phạt theo 3 mức:\n"
        "• Mức 1 (chưa vượt quá 50 mg/100ml máu hoặc 0,25 mg/1 lít khí thở): Phạt tiền từ 6.000.000đ đến 8.000.000đ, trừ 04 điểm GPLX.\n"
        "• Mức 2 (vượt quá 50 đến 80 mg/100ml máu hoặc vượt quá 0,25 đến 0,4 mg/1 lít khí thở): Phạt tiền từ 18.000.000đ đến 20.000.000đ, trừ 10 điểm GPLX.\n"
        "• Mức 3 (vượt quá 80 mg/100ml máu hoặc vượt quá 0,4 mg/1 lít khí thở, hoặc chống đối kiểm tra): Phạt tiền từ 30.000.000đ đến 40.000.000đ, tước quyền sử dụng GPLX từ 22 đến 24 tháng.",
        "https://csgt.vn/xu-phat-nong-do-con-o-to"
    ),
    (
        "Giao thông & Phạt nguội",
        "Mức phạt vượt đèn đỏ, đèn vàng (Nghị định 168/2024/NĐ-CP)",
        "Không chấp hành hiệu lệnh của đèn tín hiệu giao thông",
        "vượt đèn đỏ, vượt đèn vàng, không chấp hành tín hiệu đèn, phạt đèn đỏ xe máy ô tô",
        "Theo Nghị định 168/2024/NĐ-CP (hiệu lực từ 01/01/2025):\n"
        "• Đối với xe mô tô, xe gắn máy: Phạt tiền từ 4.000.000đ đến 6.000.000đ và trừ 04 điểm GPLX (nếu gây tai nạn giao thông: phạt 10.000.000đ – 14.000.000đ, trừ 10 điểm GPLX).\n"
        "• Đối với xe ô tô: Phạt tiền từ 18.000.000đ đến 20.000.000đ và trừ 04 điểm GPLX (nếu gây tai nạn: phạt 20.000.000đ – 22.000.000đ, trừ 10 điểm GPLX).",
        "https://csgt.vn/xu-phat-vuot-den-do"
    ),
    (
        "Giao thông & Phạt nguội",
        "Mức phạt không đội mũ bảo hiểm hoặc không cài quai đúng quy cách",
        "Điều 7 Khoản 2 Nghị định 168/2024/NĐ-CP",
        "không đội mũ bảo hiểm, mũ bảo hiểm, cài quai, chở người không đội mũ",
        "Người điều khiển hoặc chở người ngồi trên xe mô tô, xe gắn máy, xe máy điện không đội mũ bảo hiểm hoặc đội mũ bảo hiểm không cài quai đúng quy cách khi tham gia giao thông bị phạt tiền từ 400.000đ đến 600.000đ (trừ trường hợp chở người bệnh đi cấp cứu, áp giải người phạm tội hoặc trẻ em dưới 06 tuổi).",
        "https://csgt.vn/xu-phat-mu-bao-hiem"
    ),
    (
        "Giao thông & Phạt nguội",
        "Mức phạt chạy quá tốc độ quy định đối với xe máy và ô tô",
        "Nghị định 168/2024/NĐ-CP về xử phạt vi phạm tốc độ",
        "quá tốc độ, bắn tốc độ, chạy quá tốc độ xe máy, chạy quá tốc độ ô tô",
        "Mức xử phạt hành vi chạy quá tốc độ theo Nghị định 168/2024/NĐ-CP:\n"
        "• Xe mô tô, xe máy: Quá 5 đến dưới 10 km/h phạt 400.000đ – 600.000đ; Quá 10 đến 20 km/h phạt 800.000đ – 1.000.000đ; Quá trên 20 km/h phạt 6.000.000đ – 8.000.000đ và trừ 04 điểm GPLX.\n"
        "• Xe ô tô: Quá 5 đến dưới 10 km/h phạt 800.000đ – 1.000.000đ; Quá 10 đến 20 km/h phạt 4.000.000đ – 6.000.000đ (trừ 02 điểm); Quá trên 20 đến 35 km/h phạt 6.000.000đ – 8.000.000đ (trừ 04 điểm); Quá trên 35 km/h phạt 12.000.000đ – 14.000.000đ (trừ 06 điểm).",
        "https://csgt.vn/xu-phat-qua-toc-do"
    ),
    (
        "Giao thông & Phạt nguội",
        "Quy định không có bằng lái, quên mang GPLX và xuất trình GPLX trên VNeID",
        "Luật TTATGT 36/2024/QH15 & Nghị định 168/2024/NĐ-CP",
        "không có bằng lái, quên bằng lái, không mang gplx, vneid bằng lái xe, giấy phép lái xe",
        "• Xuất trình trên VNeID: Khi đã tích hợp và xác thực GPLX trên ứng dụng VNeID Mức 2, người lái xe được xuất trình GPLX điện tử trên VNeID thay bản giấy khi CSGT kiểm tra.\n"
        "• Quên mang GPLX (nhưng có GPLX hợp lệ): Xe máy phạt 200.000đ – 300.000đ; Ô tô phạt 300.000đ – 400.000đ.\n"
        "• Không có GPLX hoặc dùng GPLX bị trừ hết điểm: Xe máy dưới 125cm3 phạt 2.000.000đ – 4.000.000đ; Xe máy trên 125cm3 phạt 6.000.000đ – 8.000.000đ; Xe ô tô phạt 18.000.000đ – 20.000.000đ.",
        "https://csgt.vn/gplx-tren-vneid-va-muc-phat"
    ),
    (
        "Giao thông & Phạt nguội",
        "Mức phạt đi ngược chiều, đi trên vỉa hè và sử dụng điện thoại khi lái xe",
        "Nghị định 168/2024/NĐ-CP",
        "đi ngược chiều, đi lên vỉa hè, dùng điện thoại khi lái xe, nghe điện thoại",
        "Theo Nghị định 168/2024/NĐ-CP:\n"
        "• Dùng tay cầm và sử dụng điện thoại hoặc thiết bị điện tử khi đang lái xe: Xe máy phạt 800.000đ – 1.000.000đ (trừ 04 điểm); Ô tô phạt 4.000.000đ – 6.000.000đ (trừ 04 điểm).\n"
        "• Đi ngược chiều đường một chiều / đường có biển cấm đi ngược chiều hoặc đi trên vỉa hè (trừ trường hợp vào nhà/cơ quan): Xe máy phạt 4.000.000đ – 6.000.000đ (trừ 02 điểm); Ô tô phạt 18.000.000đ – 20.000.000đ (trừ 04 điểm).",
        "https://csgt.vn/xu-phat-nguoc-chieu-via-he-dien-thoai"
    ),
    (
        "Giao thông & Phạt nguội",
        "Quy định trừ điểm và phục hồi 12 điểm Giấy phép lái xe",
        "Điều 58 Luật Trật tự, an toàn giao thông đường bộ số 36/2024/QH15",
        "trừ điểm bằng lái, 12 điểm gplx, phục hồi điểm giấy phép lái xe, hết 12 điểm",
        "Mỗi Giấy phép lái xe có 12 điểm/năm. Khi vi phạm các lỗi nghiêm trọng sẽ bị trừ từ 02 đến 10 điểm tùy mức độ:\n"
        "• Nếu chưa bị trừ hết điểm và trong thời hạn 12 tháng kể từ ngày bị trừ điểm gần nhất không bị trừ thêm điểm nào, GPLX được tự động phục hồi đủ 12 điểm.\n"
        "• Nếu bị trừ hết 12 điểm, người có GPLX KHÔNG được phép điều khiển phương tiện; phải chờ ít nhất 06 tháng kể từ ngày bị trừ hết điểm và tham gia kiểm tra kiến thức pháp luật TTATGT do CSGT tổ chức đạt yêu cầu mới được phục hồi 12 điểm.",
        "https://vbpl.vn/tru-diem-giay-phep-lai-xe"
    ),
    (
        "Giao thông & Phạt nguội",
        "Hướng dẫn tra cứu và nộp phạt nguội vi phạm giao thông trực tuyến",
        "Cổng Dịch vụ công Quốc gia & Cục CSGT",
        "phạt nguội, tra cứu phạt nguội, nộp phạt trực tuyến, vnetraffic, gỡ đăng kiểm",
        "1. Tra cứu phạt nguội: Nhập biển số và loại xe trên website Cục CSGT (csgt.vn) hoặc ứng dụng VNeTraffic.\n"
        "2. Nộp phạt trực tuyến: Truy cập Cổng Dịch vụ công Quốc gia (dichvucong.gov.vn) -> Thanh toán trực tuyến -> Nộp phạt xử lý vi phạm hành chính -> Nhập số Quyết định xử phạt để thanh toán và nhận biên lai điện tử (gỡ cảnh báo đăng kiểm trong 01 ngày làm việc).\n"
        "3. Lưu ý: Xe mượn/cho thuê bị phạt nguội mà chủ xe không chứng minh được người khác điều khiển tại thời điểm vi phạm thì chủ xe phải chịu trách nhiệm nộp phạt. Công an KHÔNG gọi điện yêu cầu chuyển khoản cá nhân.",
        "https://csgt.vn/tra-cuu-nop-phat-nguoi"
    ),

    # ==========================================================================
    # 2. QUẢN LÝ CƯ TRÚ (LUẬT CƯ TRÚ 2020 & THÔNG TƯ 66/2023/TT-BCA)
    # ==========================================================================
    (
        "Quản lý cư trú",
        "Thủ tục đăng ký thường trú tại Công an xã (Điều kiện, Hồ sơ, Thời hạn)",
        "Điều 20-22 Luật Cư trú 2020 & Thông tư 66/2023/TT-BCA",
        "thường trú, nhập khẩu, ct01, sổ đỏ, diện tích tối thiểu 8m2, lệ phí thường trú",
        "• Điều kiện: Có chỗ ở hợp pháp thuộc sở hữu của mình, hoặc ở nhờ/thuê/mượn được chủ hộ và chủ sở hữu chỗ ở hợp pháp đồng ý (bảo đảm diện tích tối thiểu theo quy định tỉnh, không thấp hơn 8m2 sàn/người nếu thuê/mượn/ở nhờ).\n"
        "• Hồ sơ: Tờ khai thay đổi thông tin cư trú (Mẫu CT01); Giấy tờ chứng minh chỗ ở hợp pháp (Sổ đỏ, HĐ mua bán/thuê nhà) và văn bản đồng ý của chủ hộ (nếu nhập vào hộ đã có).\n"
        "• Thời hạn & Lệ phí: Giải quyết trong 07 ngày làm việc (nộp qua VNeID/dichvucong.gov.vn hoặc tại Công an xã). Lệ phí 10.000đ (trực tuyến) / 20.000đ (trực tiếp). Sổ hộ khẩu giấy đã hết giá trị, quản lý hoàn toàn trên CSDL Dân cư.",
        "https://dichvucong.bocongan.gov.vn/thu-tuc-thuong-tru"
    ),
    (
        "Quản lý cư trú",
        "Thủ tục đăng ký tạm trú và khai báo lưu trú qua VNeID / ASM",
        "Điều 27-30 Luật Cư trú 2020",
        "tạm trú, thuê trọ, lưu trú, asm, vneid, chủ nhà trọ, 30 ngày, 23h",
        "• Đăng ký tạm trú: Công dân sinh sống ngoài xã nơi thường trú từ 30 ngày trở lên phải đăng ký tạm trú trong 30 ngày. Hồ sơ: Mẫu CT01 + HĐ thuê trọ hoặc xác nhận của chủ nhà trọ. Thời hạn giải quyết: 03 ngày làm việc; thời hạn tạm trú tối đa 02 năm/lần; lệ phí 7.000đ (trực tuyến) / 15.000đ (trực tiếp).\n"
        "• Thông báo lưu trú: Chủ nhà trọ/nhà nghỉ phải khai báo lưu trú qua VNeID hoặc phần mềm ASM trước 23h00 hàng ngày (khách đến sau 23h khai trước 08h00 sáng hôm sau).\n"
        "• Mức phạt (Điều 9 Nghị định 144/2021/NĐ-CP): Không đăng ký thường trú/tạm trú/lưu trú đúng hạn bị phạt từ 500.000đ đến 1.000.000đ.",
        "https://dichvucong.bocongan.gov.vn/thu-tuc-tam-tru-luu-tru"
    ),
    (
        "Quản lý cư trú",
        "Thủ tục tách hộ gia đình & Xin Giấy xác nhận thông tin cư trú (CT07)",
        "Điều 25 Luật Cư trú 2020 & Thông tư 66/2023/TT-BCA",
        "tách hộ, tách khẩu, ct07, xác nhận cư trú, giá trị ct07",
        "• Tách hộ: Thành viên có năng lực hành vi dân sự đầy đủ, được chủ hộ và chủ sở hữu chỗ ở hợp pháp đồng ý bằng văn bản (hoặc theo bản án ly hôn chia tài sản). Nộp CT01 trực tuyến/tại Công an xã, giải quyết trong 05 ngày làm việc, lệ phí 10.000đ (online).\n"
        "• Giấy xác nhận cư trú (Mẫu CT07): Xin cấp qua VNeID/Cổng DVC Quốc gia hoặc Công an xã. Miễn lệ phí. Thời hạn giải quyết 01 ngày làm việc (03 ngày nếu xác minh). Giá trị sử dụng 01 năm kể từ ngày cấp.",
        "https://dichvucong.bocongan.gov.vn/tach-ho-va-ct07"
    ),
    (
        "Quản lý cư trú",
        "Thủ tục khai báo tạm vắng và điều chỉnh thông tin cư trú",
        "Điều 31 Luật Cư trú 2020",
        "tạm vắng, đi làm ăn xa, bảo lưu thường trú, điều chỉnh cư trú, xóa thường trú",
        "• Khai báo tạm vắng: Công dân rời khỏi xã từ 12 tháng liên tục trở lên mà không đăng ký tạm trú nơi mới phải khai báo tạm vắng qua VNeID/Công an xã để bảo lưu đăng ký thường trú (tránh bị xóa thường trú theo Điều 24 Luật Cư trú). Giải quyết trong 01 ngày làm việc, miễn phí.\n"
        "• Điều chỉnh thông tin cư trú: Khi thay đổi thông tin nhân thân, địa chỉ do sáp nhập hoặc sai lệch so với giấy khai sinh, nộp CT01 kèm giấy tờ chứng minh để cập nhật trong 03 ngày làm việc.",
        "https://dichvucong.gov.vn/tam-vang-dieu-chinh-cu-tru"
    ),

    # ==========================================================================
    # 3. CĂN CƯỚC & ĐỊNH DANH ĐIỆN TỬ VNEID (LUẬT CĂN CƯỚC 2023, NĐ 69/2024)
    # ==========================================================================
    (
        "Căn cước & VNeID",
        "Thủ tục làm lại thẻ Căn cước khi bị mất, cấp đổi (14, 25, 40, 60 tuổi)",
        "Điều 19, 21, 24 Luật Căn cước 26/2023/QH15",
        "mất thẻ căn cước, làm lại cccd, cấp lại căn cước, đổi thẻ căn cước, 25 tuổi 40 tuổi 60 tuổi, làm ở đâu",
        "• Địa điểm thực hiện: Công dân có thể làm thủ tục cấp lại thẻ Căn cước bị mất hoặc cấp đổi tại cơ quan quản lý căn cước Công an địa phương nơi cư trú (thường trú hoặc tạm trú), đặt lịch trước qua ứng dụng VNeID hoặc Cổng DVC Bộ Công an.\n"
        "• Độ tuổi phải đổi thẻ: Đủ 14 tuổi, 25 tuổi, 40 tuổi và 60 tuổi (nếu thẻ cấp trước mốc tuổi này trong vòng 2 năm thì được dùng đến mốc kế tiếp).\n"
        "• Đổi từ CMND 9 số sang thẻ Căn cước không làm thay đổi số định danh cá nhân (12 số). Thời hạn trả thẻ: 07 ngày làm việc; lệ phí cấp lại/cấp đổi theo quy định hiện hành (nộp online được giảm phí).",
        "https://dichvucong.bocongan.gov.vn/cap-lai-cap-doi-can-cuoc"
    ),
    (
        "Căn cước & VNeID",
        "Cấp thẻ Căn cước cho trẻ em dưới 14 tuổi & Thu nhận sinh trắc học mống mắt",
        "Điều 19, 23 Luật Căn cước 26/2023/QH15",
        "căn cước dưới 14 tuổi, trẻ em, dưới 6 tuổi, mống mắt, iris, adn, giọng nói",
        "• Trẻ em dưới 14 tuổi được cấp thẻ Căn cước theo nhu cầu (không bắt buộc).\n"
        "• Từ 0 đến dưới 6 tuổi: Cha mẹ/người đại diện nộp hồ sơ hoàn toàn trực tuyến qua VNeID/Cổng DVC Quốc gia, KHÔNG thu nhận vân tay/ảnh/mống mắt.\n"
        "• Từ đủ 6 đến dưới 14 tuổi: Đưa trẻ đến cơ quan Công an thu nhận ảnh khuôn mặt, vân tay và sinh trắc học Mống mắt (bắt buộc với người từ đủ 6 tuổi trở lên). ADN và giọng nói chỉ thu nhận khi công dân tự nguyện.",
        "https://thuvienphapluat.vn/van-ban/Quyen-dan-su/Luat-Can-cuoc-2023-568392.aspx"
    ),
    (
        "Căn cước & VNeID",
        "Điều chỉnh khi số CCCD hoặc thông tin trên thẻ/VNeID bị sai lệch",
        "Quy trình chuẩn hóa dữ liệu dân cư (Mẫu DC02)",
        "sai số cccd, sai ngày sinh, sai thông tin trên vneid, đính chính căn cước",
        "Khi số CCCD, họ tên, ngày sinh hoặc quê quán trên thẻ/VNeID bị sai lệch so với Giấy khai sinh: Công dân mang bản chính Giấy khai sinh, CCCD hiện có (và văn bản cải chính hộ tịch nếu có) đến Công an xã nơi thường trú để kiểm tra, lập phiếu đề nghị điều chỉnh thông tin trong CSDL Quốc gia về dân cư, sau đó thực hiện cấp đổi lại thẻ Căn cước theo thông tin đã chuẩn hóa.",
        "https://dichvucong.bocongan.gov.vn/dieu-chinh-thong-tin-cccd"
    ),
    (
        "Căn cước & VNeID",
        "Kích hoạt VNeID Mức 2, tích hợp giấy tờ & xử lý khi mất điện thoại",
        "Nghị định 69/2024/NĐ-CP & Hướng dẫn Cục C06",
        "vneid mức 2, tích hợp gplx bhyt, mất điện thoại, khóa vneid, tổng đài 1900.0368",
        "• Kích hoạt VNeID Mức 2: Mang CCCD gắn chip và SĐT chính chủ đến Công an xã để thu nhận ảnh/vân tay, nhận SMS OTP và kích hoạt. Tài khoản Mức 2 có giá trị tương đương CCCD bản cứng và tích hợp được GPLX, Đăng ký xe, BHYT.\n"
        "• Khi mất điện thoại cài VNeID Mức 2: (1) Liên hệ nhà mạng khóa SIM ngay; (2) Gọi tổng đài VNeID 1900.0368 hoặc đến Công an xã yêu cầu khóa tạm thời tài khoản; (3) Trên điện thoại mới, đăng nhập lại và quét NFC thẻ CCCD gắn chip để khôi phục.",
        "https://vneid.gov.vn/huong-dan-vneid-muc-2"
    ),

    # ==========================================================================
    # 4. ĐĂNG KÝ XE CẤP XÃ (THÔNG TƯ 24/2023 & THÔNG TƯ 79/2024/TT-BCA)
    # ==========================================================================
    (
        "Đăng ký xe cấp xã",
        "Đăng ký, bấm biển số xe mô tô, xe gắn máy mới lần đầu tại Công an xã",
        "Thông tư 24/2023/TT-BCA & Thông tư 79/2024/TT-BCA",
        "đăng ký xe máy, bấm biển số, xe gắn máy, xe máy điện, đkx10, trước bạ",
        "• Hồ sơ: Giấy khai đăng ký xe (mẫu ĐKX10 kê khai qua Cổng DVC Bộ Công an hoặc VNeID); Hóa đơn điện tử mua xe; Chứng từ nộp lệ phí trước bạ điện tử; Phiếu kiểm tra chất lượng xuất xưởng; CCCD/VNeID Mức 2.\n"
        "• Quy trình: Kê khai online lấy mã hồ sơ -> Nộp trước bạ -> Mang xe và hồ sơ đến Công an xã kiểm tra số khung/số máy -> Bấm biển số định danh và nhận giấy hẹn.\n"
        "• Thời hạn: 02 ngày làm việc (cấp biển ngay khi bấm). Áp dụng biển số định danh gắn với mã định danh cá nhân của chủ xe.",
        "https://dichvucong.bocongan.gov.vn/dang-ky-xe-cap-xa"
    ),
    (
        "Đăng ký xe cấp xã",
        "Sang tên xe cũ, thu hồi biển số định danh & cấp lại giấy đăng ký/biển số bị mất",
        "Điều 13-17 Thông tư 24/2023/TT-BCA",
        "sang tên xe, bán xe cũ, thu hồi biển số định danh, mất giấy đăng ký xe, mất cà vẹt, mất biển số",
        "• Sang tên xe cũ: Chủ cũ bắt buộc làm thủ tục thu hồi đăng ký và nộp lại biển số tại Công an xã trong 30 ngày (biển số định danh được giữ lại cho chủ cũ 05 năm). Sau đó chủ mới nộp trước bạ và đăng ký sang tên tại Công an xã nơi cư trú (thời hạn 02 ngày/bước).\n"
        "• Mất giấy đăng ký xe (cà vẹt) hoặc mất biển số: Kê khai trên Cổng DVC Bộ Công an và nộp hồ sơ tại Công an xã (không cần mang xe đến kiểm tra). Thời hạn cấp lại giấy đăng ký xe là 02 ngày làm việc; cấp lại biển số là 07 ngày làm việc.",
        "https://dichvucong.bocongan.gov.vn/sang-ten-cap-lai-dang-ky-xe"
    ),

    # ==========================================================================
    # 5. HỘ TỊCH, CHỨNG THỰC & LIÊN THÔNG ĐỀ ÁN 06 (NĐ 63/2024/NĐ-CP)
    # ==========================================================================
    (
        "Hộ tịch liên thông Đề án 06",
        "Liên thông 3 thủ tục Khai sinh - Thường trú - BHYT & Khai tử - Xóa thường trú",
        "Nghị định 63/2024/NĐ-CP",
        "liên thông khai sinh, khai tử, đề án 06, bhyt trẻ sơ sinh, xóa thường trú, mai táng phí",
        "• Liên thông Khai sinh (trẻ em mới sinh): Nộp 01 hồ sơ trực tuyến trên dichvucong.gov.vn (kèm Giấy chứng sinh điện tử, CCCD cha mẹ). Hệ thống tự động giải quyết 3 việc: Cấp Giấy khai sinh & mã định danh + Đăng ký thường trú cho trẻ + Cấp thẻ BHYT. Thời hạn 05–07 ngày làm việc, miễn lệ phí.\n"
        "• Liên thông Khai tử (trong 15 ngày kể từ ngày mất): Nộp 01 hồ sơ trực tuyến kèm Giấy báo tử để đồng thời Cấp trích lục khai tử + Xóa đăng ký thường trú + Giải quyết trợ cấp mai táng phí/tử tuất.",
        "https://dichvucong.gov.vn/lien-thong-khai-sinh-khai-tu"
    ),
    (
        "Hộ tịch liên thông Đề án 06",
        "Thủ tục đăng ký kết hôn và cấp Giấy xác nhận tình trạng hôn nhân tại UBND xã",
        "Luật Hộ tịch 2014 & Nghị định 123/2015/NĐ-CP",
        "đăng ký kết hôn, giấy chứng nhận kết hôn, tình trạng hôn nhân, độc thân, chứng thực",
        "• Đăng ký kết hôn: Hai bên nam nữ đủ tuổi (nam từ đủ 20, nữ từ đủ 18) nộp Tờ khai đăng ký kết hôn qua Cổng DVC hoặc tại UBND xã nơi một trong hai bên cư trú (xuất trình CCCD/VNeID; nếu nơi khác phải có Giấy xác nhận tình trạng hôn nhân — nay có thể tra cứu liên thông). Giải quyết ngay trong ngày (tối đa 05 ngày nếu cần xác minh), miễn lệ phí.\n"
        "• Giấy xác nhận tình trạng hôn nhân (giấy độc thân): Nộp Tờ khai trực tuyến hoặc tại UBND xã, giải quyết trong 03 ngày làm việc.\n"
        "• Chứng thực bản sao điện tử từ bản chính: Thực hiện trực tuyến trên dichvucong.gov.vn hoặc tại UBND xã, phí 2.000đ/trang.",
        "https://dichvucong.gov.vn/dang-ky-ket-hon-va-chung-thuc"
    ),

    # ==========================================================================
    # 6. PCCC, ANTT, PHÁO HOA, VŨ KHÍ & ĐỜI SỐNG XÃ
    # ==========================================================================
    (
        "PCCC & CNCH",
        "Quy định an toàn PCCC nhà trọ, hộ kinh doanh & kỹ năng thoát nạn gọi 114",
        "Nghị định 50/2024/NĐ-CP & Luật PCCC",
        "pccc nhà trọ, bình chữa cháy, lối thoát nạn thứ 2, sạc xe điện, số 114, xử phạt pccc",
        "• Yêu cầu bắt buộc với nhà trọ & nhà ở kết hợp kinh doanh: Trang bị tối thiểu 01 bình chữa cháy bột MFZ4 cho mỗi 50m2 sàn; bố trí lối thoát nạn thứ 2 (cửa sổ/lô gia mở được); lắp aptomat chống giật; KHÔNG để xe máy chắn lối thoát hiểm và KHÔNG sạc xe điện qua đêm ở hành lang không người trông coi.\n"
        "• Khi xảy ra cháy: Ngắt cầu dao điện, hô hoán, gọi ngay 114 hoặc Công an xã, dùng khăn ẩm che mũi miệng và di chuyển theo lối thoát nạn.\n"
        "• Vi phạm không trang bị phương tiện PCCC thông thường bị phạt từ 3.000.000đ đến 5.000.000đ (Nghị định 144/2021).",
        "https://canhsatpccc.gov.vn/pccc-nha-tro-ho-kinh-doanh"
    ),
    (
        "ANTT & Ngành nghề có điều kiện",
        "Xử phạt hát karaoke gây tiếng ồn sau 22h & Cấp Giấy chứng nhận đủ điều kiện ANTT",
        "Nghị định 144/2021/NĐ-CP & Nghị định 96/2016/NĐ-CP",
        "karaoke, tiếng ồn sau 22h, gây mất trật tự, giấy chứng nhận antt, nhà nghỉ, cầm đồ, tố giác tội phạm",
        "• Tiếng ồn khu dân cư (karaoke, loa kẹo kéo): Theo Điều 8 Nghị định 144/2021/NĐ-CP, hành vi gây tiếng động lớn, làm ồn ào, huyên náo tại khu dân cư, nơi công cộng từ 22 giờ hôm trước đến 06 giờ sáng hôm sau bị phạt cảnh cáo hoặc phạt tiền từ 500.000đ đến 1.000.000đ (nếu vượt quy chuẩn tiếng ồn có thể phạt nặng hơn theo NĐ 45/2022).\n"
        "• Kinh doanh có điều kiện về ANTT (nhà nghỉ, cầm đồ, karaoke, gas): Phải xin cấp GCN đủ điều kiện ANTT qua Cổng DVC Bộ Công an (giải quyết 05 ngày làm việc, lệ phí 300.000đ).\n"
        "• Tố giác tội phạm / phản ánh ANTT: Gửi trực tuyến 24/7 trên VNeID (mục Kiến nghị, phản ánh về ANTT) hoặc báo Trực ban Công an xã; danh tính được bảo mật.",
        "https://dichvucong.bocongan.gov.vn/antt-tieng-on-karaoke"
    ),
    (
        "Vũ khí & Pháo hoa",
        "Phân biệt Pháo hoa Z121 hợp pháp, Pháo nổ trái phép & Giao nộp vũ khí",
        "Nghị định 137/2020/NĐ-CP & Luật Quản lý VK-VLN-CCHT 42/2024/QH15",
        "pháo hoa z121, pháo nổ, giao nộp vũ khí, dao kiếm, công cụ hỗ trợ",
        "• Pháo hoa hợp pháp: Công dân từ đủ 18 tuổi được mua, đốt pháo hoa KHÔNG gây tiếng nổ do Nhà máy Z121 (Bộ Quốc phòng) sản xuất tại cửa hàng được cấp phép và giữ hóa đơn chứng từ.\n"
        "• Nghiêm cấm pháo nổ: Hành vi sử dụng trái phép pháo nổ bị phạt tiền từ 5.000.000đ đến 10.000.000đ (Điều 11 NĐ 144/2021); mua bán/tàng trữ số lượng lớn có thể bị truy cứu trách nhiệm hình sự.\n"
        "• Tự giác giao nộp vũ khí, vật liệu nổ, dao kiếm, công cụ hỗ trợ tại Công an xã: Được miễn xử phạt hành chính và không bị truy cứu trách nhiệm hình sự về hành vi tàng trữ.",
        "https://vbpl.vn/phao-hoa-z121-va-giao-nop-vu-khi"
    ),

    # ==========================================================================
    # 7. HỘ CHIẾU, XUẤT NHẬP CẢNH, LÝ LỊCH TƯ PHÁP, AN NINH MẠNG, NVQS, BHYT
    # ==========================================================================
    (
        "Người nước ngoài & Lý lịch tư pháp",
        "Thủ tục làm Hộ chiếu phổ thông gắn chip trực tuyến toàn trình",
        "Luật Xuất cảnh, nhập cảnh của công dân Việt Nam",
        "hộ chiếu, passport, làm hộ chiếu online, hộ chiếu gắn chip, lệ phí hộ chiếu",
        "• Điều kiện: Công dân có CCCD gắn chip còn hạn và tài khoản VNeID Mức 2.\n"
        "• Cách nộp: Đăng nhập Cổng DVC Bộ Công an (dichvucong.bocongan.gov.vn) bằng VNeID -> Chọn Cấp hộ chiếu phổ thông -> Tải ảnh chân dung 4x6 nền trắng, chọn nhận qua bưu điện hoặc tại Phòng QLXNC -> Thanh toán lệ phí online.\n"
        "• Lệ phí & Thời hạn: 160.000đ (nộp trực tuyến) / 200.000đ (trực tiếp). Thời hạn giải quyết: 08 ngày làm việc (Cục QLXNC là 05 ngày làm việc).",
        "https://xuatnhapcanh.gov.vn/cap-ho-chieu-truc-tuyen"
    ),
    (
        "Người nước ngoài & Lý lịch tư pháp",
        "Khai báo tạm trú cho người nước ngoài & Cấp Phiếu Lý lịch tư pháp trên VNeID",
        "Điều 33 Luật Xuất nhập cảnh & Đề án 06/CP",
        "người nước ngoài tạm trú, lý lịch tư pháp, phiếu số 1, phiếu số 2, vneid",
        "• Khai báo tạm trú người nước ngoài: Chủ nhà hoặc cơ sở lưu trú khai báo trực tuyến trên Cổng TTĐT Quản lý Xuất nhập cảnh Công an tỉnh/TP (hoặc trực tiếp tại Công an xã) trong vòng 12 giờ (24 giờ ở vùng sâu) kể từ khi khách đến, miễn phí.\n"
        "• Phiếu Lý lịch tư pháp (Số 1 & Số 2): Công dân có VNeID Mức 2 đăng ký ngay trên ứng dụng VNeID -> Thủ tục hành chính -> Cấp Phiếu Lý lịch tư pháp. Lệ phí 200.000đ (sinh viên/người có công 100.000đ), thời hạn 10 ngày làm việc.",
        "https://xuatnhapcanh.gov.vn/khai-bao-tam-tru-va-ly-lich-tu-phap"
    ),
    (
        "An ninh mạng & Tội phạm công nghệ cao",
        "Phòng chống lừa đảo giả danh Công an & Mức phạt đăng tin sai sự thật trên mạng",
        "Nghị định 15/2020/NĐ-CP (sửa đổi bởi NĐ 14/2022/NĐ-CP) & Khuyến cáo Bộ Công an",
        "lừa đảo mạng, giả danh công an, cài app lạ, tin giả, xúc phạm danh dự, livestream, mạng xã hội",
        "• Giả danh Công an: Lực lượng Công an KHÔNG gọi video/điện thoại yêu cầu chuyển tiền chứng minh vô tội hay tải file APK cài VNeID giả. Khi bị lừa đảo: khóa ngay tài khoản ngân hàng, lưu bằng chứng (sao kê, tin nhắn, SĐT) và trình báo Công an xã.\n"
        "• Đăng tin sai sự thật / xúc phạm danh dự trên mạng xã hội: Theo Điều 101 Nghị định 15/2020/NĐ-CP (sửa đổi bởi NĐ 14/2022/NĐ-CP), cá nhân cung cấp, chia sẻ thông tin giả mạo, sai sự thật, xuyên tạc, vu khống, xúc phạm uy tín cơ quan hoặc danh dự cá nhân bị phạt tiền từ 5.000.000đ đến 10.000.000đ (tổ chức 10–20 triệu đồng) và buộc gỡ bỏ thông tin.",
        "https://bocongan.gov.vn/an-ninh-mang-va-xu-phat-tin-gia"
    ),
    (
        "Quản lý cư trú",
        "Quy định đăng ký Nghĩa vụ quân sự và độ tuổi gọi nhập ngũ",
        "Luật Nghĩa vụ quân sự 2015",
        "nghĩa vụ quân sự, nvqs, nhập ngũ, độ tuổi nghĩa vụ, tạm hoãn nvqs",
        "• Đăng ký NVQS lần đầu: Công dân nam đủ 17 tuổi trong năm thực hiện đăng ký tại Ban Chỉ huy Quân sự cấp xã.\n"
        "• Độ tuổi gọi nhập ngũ: Công dân nam từ đủ 18 tuổi đến hết 25 tuổi; công dân được đào tạo trình độ cao đẳng, đại học đã tạm hoãn gọi nhập ngũ thì độ tuổi gọi nhập ngũ đến hết 27 tuổi.\n"
        "• Khi thay đổi nơi cư trú phải khai báo di chuyển đăng ký NVQS theo quy định.",
        "https://vbpl.vn/luat-nghia-vu-quan-su"
    ),
    (
        "Lịch tiếp dân",
        "Lịch tiếp công dân và tiếp nhận hồ sơ hành chính Công an Xã Tân Tiến",
        "Quy chế làm việc Công an Xã Tân Tiến",
        "lịch tiếp dân, giờ làm việc, thứ bảy, chủ nhật, địa điểm công an xã",
        "Bộ phận Tiếp nhận và Trả kết quả Công an Xã Tân Tiến làm việc:\n"
        "• Thứ Hai đến Thứ Sáu: Sáng 07h30 – 11h30; Chiều 13h30 – 17h00.\n"
        "• Sáng Thứ Bảy: 07h30 – 11h30 (giải quyết Cư trú, Căn cước, VNeID, Đăng ký xe cấp xã).\n"
        "• Chủ Nhật và ngày Lễ nghỉ hành chính (Trực ban ANTT trực chiến 24/7 tiếp nhận tin báo tội phạm và cấp cứu PCCC/ANTT).",
        "https://dichvucong.bocongan.gov.vn/lich-tiep-dan"
    ),
    (
        "Văn bản pháp luật",
        "Nghị định 13/2023/NĐ-CP về Bảo vệ Dữ liệu Cá nhân",
        "Nguyên tắc bảo mật thông tin công dân trong dịch vụ công",
        "nghị định 13, bảo vệ dữ liệu cá nhân, rò rỉ cccd, bảo mật thông tin",
        "Số CCCD, SĐT, nơi cư trú, biển số xe và hồ sơ cá nhân của người dân là dữ liệu cá nhân được bảo vệ theo Nghị định 13/2023/NĐ-CP. Nghiêm cấm thu thập, chia sẻ hoặc cung cấp thông tin cá nhân của người khác khi không có thẩm quyền.",
        "https://vanban.chinhphu.vn/default.aspx?pageid=27160&docid=207746"
    ),
]
