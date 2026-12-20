(function (global) {
  'use strict';

  var CATEGORY_PRIORITY = {
    CUSTOM: 100,
    RRN: 95,
    FRN: 95,
    CRN: 90,
    BRN: 88,
    CARD: 85,
    EMAIL: 82,
    ACCOUNT: 80,
    PHONE: 78,
    ADDRESS: 70,
    NAME: 60
  };

  var TOKEN_LABELS = {
    ko: {
      RRN: '주민번호',
      FRN: '외국인번호',
      CRN: '법인번호',
      BRN: '사업자번호',
      CARD: '카드번호',
      EMAIL: '이메일',
      ACCOUNT: '계좌번호',
      PHONE: '전화번호',
      ADDRESS: '주소',
      NAME: '인명',
      CUSTOM: '사내용어'
    },
    en: {
      RRN: 'KR_RRN',
      FRN: 'KR_FRN',
      CRN: 'KR_CRN',
      BRN: 'KR_BRN',
      CARD: 'CARD',
      EMAIL: 'EMAIL',
      ACCOUNT: 'ACCOUNT',
      PHONE: 'PHONE',
      ADDRESS: 'ADDRESS',
      NAME: 'PERSON',
      CUSTOM: 'CUSTOM'
    }
  };

  var LABEL_TO_CATEGORY = {};
  Object.keys(TOKEN_LABELS).forEach(function (lang) {
    Object.keys(TOKEN_LABELS[lang]).forEach(function (cat) {
      LABEL_TO_CATEGORY[TOKEN_LABELS[lang][cat]] = cat;
    });
  });

  var SINGLE_SURNAMES = '김이박최정강조윤장임한오서신권황안송전홍유고문양손배백허남심노하곽성차주우구민류나진지엄채원천방공현함변염여추도소석선설마길연위표명기반왕금옥육인맹제모탁국어은편용예경봉사부황';
  var DOUBLE_SURNAMES = ['남궁', '선우', '제갈', '황보', '사공', '서문', '독고', '동방', '어금', '망절', '소봉', '장곡'];
  var NAME_STOPWORDS = new Set([
    '계약자', '담당자', '대표자', '신청인', '수신인', '발신인', '작성자', '연락처',
    '사업자', '법인명', '회사명', '고객명', '예금주', '상호명', '개인정보', '주민번호',
    '전화번호', '계좌번호', '카드번호', '사업장', '이메일', '선생님', '본부장', '부사장',
    '대표이사', '매니저', '책임자', '관리자', '사용자', '이용자', '당사자', '제3자',
    '갑을병', '우리회사', '귀사', '당사', '본인', '대리인', '소유자', '임직원', '직원들',
    '경영진', '위원장', '부서장', '팀원들', '해당자', '대상자', '응답자', '발주처',
    '수주처', '거래처', '협력사', '고객사', '관계자', '보호자', '법정대리', '가입자',
    '해지자', '납세자', '청구인', '피고인', '원고인', '증인', '참고인', '보증인',
    '임대인', '임차인', '매도인', '매수인', '발주자', '수급자', '공급자', '소비자',
    '민원인', '제보자', '신고자', '문의자', '방문자', '결제자', '주문자', '수령인',
    '보내는', '받는', '관련', '전체', '신규', '기존', '내부', '외부', '기타', '상세',
    '일반', '특별', '최종', '초기', '예상', '실제', '주요', '공동', '단독', '직접',
    '간접', '온라인', '오프라인', '시스템', '서비스', '데이터', '프로젝트', '문서명',
    '한국', '서울', '부산', '대구', '인천', '광주', '대전', '울산', '세종', '경기',
    '강원', '충북', '충남', '전북', '전남', '경북', '경남', '제주'
  ]);
  var TWO_CHAR_STOP = new Set([
    '우리', '해당', '신규', '기존', '이전', '다음', '담당', '개발', '기획', '영업',
    '인사', '재무', '법무', '보안', '총무', '마케', '본사', '지사', '고객', '팀원',
    '부서', '사내', '외부', '모든', '어떤', '다른'
  ]);

  var RRN_WEIGHTS = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5];
  var BRN_WEIGHTS = [1, 3, 7, 1, 3, 7, 1, 3, 5];
  var CRN_WEIGHTS = [1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2];

  function escapeRegex(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function validYYMMDD(yymmdd, centuryDigit) {
    if (!/^\d{6}$/.test(yymmdd)) return false;
    var base;
    if ('1256'.indexOf(centuryDigit) >= 0) base = 1900;
    else if ('3478'.indexOf(centuryDigit) >= 0) base = 2000;
    else return false;
    var y = base + parseInt(yymmdd.slice(0, 2), 10);
    var m = parseInt(yymmdd.slice(2, 4), 10);
    var d = parseInt(yymmdd.slice(4, 6), 10);
    if (m < 1 || m > 12 || d < 1 || d > 31) return false;
    var dt = new Date(Date.UTC(y, m - 1, d));
    return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
  }

  function isValidRrnChecksum(digits13) {
    if (!/^\d{13}$/.test(digits13)) return false;
    var s = 0;
    for (var i = 0; i < 12; i++) s += parseInt(digits13[i], 10) * RRN_WEIGHTS[i];
    var d7 = digits13[6];
    var check;
    if ('1234'.indexOf(d7) >= 0) check = (11 - (s % 11)) % 10;
    else if ('5678'.indexOf(d7) >= 0) check = (13 - (s % 11)) % 10;
    else return false;
    return check === parseInt(digits13[12], 10);
  }

  function isValidBrnChecksum(digits10) {
    if (!/^\d{10}$/.test(digits10)) return false;
    var total = 0;
    for (var i = 0; i < 9; i++) total += parseInt(digits10[i], 10) * BRN_WEIGHTS[i];
    total += Math.floor((parseInt(digits10[8], 10) * 5) / 10);
    var check = (10 - (total % 10)) % 10;
    return check === parseInt(digits10[9], 10);
  }

  function isValidCrnChecksum(digits13) {
    if (!/^\d{13}$/.test(digits13)) return false;
    var total = 0;
    for (var i = 0; i < 12; i++) total += parseInt(digits13[i], 10) * CRN_WEIGHTS[i];
    var check = (10 - (total % 10)) % 10;
    return check === parseInt(digits13[12], 10);
  }

  function isValidLuhn(digits) {
    if (!/^\d{13,19}$/.test(digits)) return false;
    var total = 0;
    for (var i = 0; i < digits.length; i++) {
      var d = parseInt(digits[digits.length - 1 - i], 10);
      if (i % 2 === 1) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      total += d;
    }
    return total % 10 === 0;
  }

  function isPlausibleName(name, allowTwoChar) {
    if (NAME_STOPWORDS.has(name)) return false;
    if (name.length < 2 || name.length > 4) return false;
    if (name.length === 2 && !allowTwoChar && TWO_CHAR_STOP.has(name)) return false;
    return true;
  }

  function isHangul(ch) {
    if (!ch) return false;
    var code = ch.charCodeAt(0);
    return code >= 0xAC00 && code <= 0xD7A3;
  }

  function resolveOverlaps(candidates) {
    var ordered = candidates.slice().sort(function (a, b) {
      var la = a.end - a.start;
      var lb = b.end - b.start;
      if (lb !== la) return lb - la;
      var pa = CATEGORY_PRIORITY[a.category] || 0;
      var pb = CATEGORY_PRIORITY[b.category] || 0;
      if (pb !== pa) return pb - pa;
      return a.start - b.start;
    });
    var accepted = [];
    for (var i = 0; i < ordered.length; i++) {
      var c = ordered[i];
      var overlap = false;
      for (var j = 0; j < accepted.length; j++) {
        var a = accepted[j];
        if (!(c.end <= a.start || c.start >= a.end)) {
          overlap = true;
          break;
        }
      }
      if (!overlap) accepted.push(c);
    }
    accepted.sort(function (a, b) {
      return a.start !== b.start ? a.start - b.start : a.end - b.end;
    });
    return accepted;
  }

  var BANK_NAMES = '(?:KB)?국민(?:은행)?|신한(?:은행)?|우리(?:은행)?|하나(?:은행)?|NH농협(?:은행)?|농협(?:은행)?|IBK기업(?:은행)?|기업(?:은행)?|KDB산업(?:은행)?|산업(?:은행)?|카카오뱅크|카뱅|토스뱅크|토스|케이뱅크|새마을(?:금고)?|수협(?:은행)?|신협|우체국|SC제일(?:은행)?|씨티(?:은행)?|대구(?:은행)?|iM뱅크|부산(?:은행)?|경남(?:은행)?|광주(?:은행)?|전북(?:은행)?|제주(?:은행)?';
  var PROVINCE = '(?:서울(?:특별시)?|부산(?:광역시)?|대구(?:광역시)?|인천(?:광역시)?|광주(?:광역시)?|대전(?:광역시)?|울산(?:광역시)?|세종(?:특별자치시)?|경기(?:도)?|강원(?:특별자치도|도)?|충청[남북]도|충[남북]|전북특별자치도|전라[남북]도|전[남북]|경상[남북]도|경[남북]|제주(?:특별자치도|도)?)';
  var TITLE_SUFFIX = '(?:대표이사|부사장|본부장|선생님|고객님|변호사|세무사|회계사|노무사|매니저|팀장|실장|부장|차장|과장|대리|주임|사원|이사|상무|전무|사장|대표|원장|교수|박사|책임|수석|위원|님|씨)';
  var NAME_BODY = '(?:(?:' + DOUBLE_SURNAMES.join('|') + ')[가-힣]{1,2}|[' + SINGLE_SURNAMES + '][가-힣]{1,2})';
  var CRN_CTX_RE = /(?:법인(?:등록)?번호|CRN|법인)\s*[:：#]?\s*$/i;
  var RRN_CTX_RE = /(?:주민(?:등록)?번호|외국인(?:등록)?번호|RRN|FRN)\s*[:：#]?\s*$/i;

  function detectEntities(text, opts) {
    if (!text) return [];
    opts = opts || {};
    var glossary = (opts.glossary || []).map(function (s) { return String(s || '').trim(); }).filter(Boolean);
    var allowSet = new Set((opts.allowlist || []).map(function (s) { return String(s || '').trim(); }).filter(Boolean));
    var allowLower = new Set();
    allowSet.forEach(function (a) { allowLower.add(a.toLowerCase()); });
    var detectNames = opts.detectNames !== false;
    var candidates = [];
    var m;

    // 1. Custom glossary
    var uniqGlossary = Array.from(new Set(glossary)).sort(function (a, b) { return b.length - a.length; });
    uniqGlossary.forEach(function (term) {
      if (allowSet.has(term) || allowLower.has(term.toLowerCase())) return;
      var rx = new RegExp(escapeRegex(term), 'g');
      while ((m = rx.exec(text)) !== null) {
        candidates.push({ category: 'CUSTOM', start: m.index, end: m.index + m[0].length, value: m[0], checksumValid: null });
      }
    });

    // 2. Hyphenated RRN / FRN
    var rrnSpans = new Set();
    var rrnHyphRe = /(?:^|[^\d])(\d{6})\s*-\s*([1-8]\d{6})(?!\d)/g;
    while ((m = rrnHyphRe.exec(text)) !== null) {
      var lead = m[0].length - (m[0].length - (m[0].search(/\d/)));
      var start = m.index + m[0].search(/\d/);
      var val = m[0].slice(m[0].search(/\d/));
      var end = start + val.length;
      var before = text.slice(Math.max(0, start - 24), start);
      if (CRN_CTX_RE.test(before)) continue;
      if (validYYMMDD(m[1], m[2][0])) {
        var cat = '1234'.indexOf(m[2][0]) >= 0 ? 'RRN' : 'FRN';
        candidates.push({ category: cat, start: start, end: end, value: val, checksumValid: isValidRrnChecksum(m[1] + m[2]) });
        rrnSpans.add(start + ':' + end);
      }
      void lead;
    }

    // 3. Compact 13-digit RRN / FRN (valid date + checksum, OR valid date under explicit RRN/FRN context)
    var rrnCompRe = /(?:^|[^\d])(\d{6})([1-8]\d{6})(?!\d)/g;
    while ((m = rrnCompRe.exec(text)) !== null) {
      var s3 = m.index + m[0].search(/\d/);
      var v3 = m[1] + m[2];
      var bef3 = text.slice(Math.max(0, s3 - 24), s3);
      var validRrn3 = isValidRrnChecksum(v3);
      if (validYYMMDD(m[1], m[2][0]) && (validRrn3 || RRN_CTX_RE.test(bef3))) {
        var c3 = '1234'.indexOf(m[2][0]) >= 0 ? 'RRN' : 'FRN';
        candidates.push({ category: c3, start: s3, end: s3 + v3.length, value: v3, checksumValid: validRrn3 });
      }
    }

    // 4. CRN
    var crnRe = /(?:^|[^\d])(\d{6})\s*-\s*(\d{7})(?!\d)/g;
    while ((m = crnRe.exec(text)) !== null) {
      var s4 = m.index + m[0].search(/\d/);
      var v4 = m[0].slice(m[0].search(/\d/));
      var e4 = s4 + v4.length;
      if (rrnSpans.has(s4 + ':' + e4)) continue;
      var bef4 = text.slice(Math.max(0, s4 - 24), s4);
      var validCrn = isValidCrnChecksum(m[1] + m[2]);
      if (CRN_CTX_RE.test(bef4) || validCrn) {
        candidates.push({ category: 'CRN', start: s4, end: e4, value: v4, checksumValid: validCrn });
      }
    }

    // 5. BRN
    var brnRe = /(?:^|[^\d])(\d{3})-(\d{2})-(\d{5})(?!\d)/g;
    while ((m = brnRe.exec(text)) !== null) {
      var off5 = m[0].search(/\d/);
      var s5 = m.index + off5;
      var v5 = m[1] + '-' + m[2] + '-' + m[3];
      if (isValidBrnChecksum(m[1] + m[2] + m[3])) {
        candidates.push({ category: 'BRN', start: s5, end: s5 + v5.length, value: v5, checksumValid: true });
      }
    }

    // 6. Card (Luhn; 4-4-4-3/4, 4-6-5, or compact 15-16 digits)
    var cardRe = /(?:^|[^\d])(\d{4}([ -])\d{4}\2\d{4}\2\d{3,4}|\d{4}([ -])\d{6}\3\d{5}|\d{15,16})(?!\d)/g;
    while ((m = cardRe.exec(text)) !== null) {
      var off6 = m[0].search(/\d/);
      var s6 = m.index + off6;
      var v6 = m[1];
      var digits6 = v6.replace(/\D+/g, '');
      if (isValidLuhn(digits6)) {
        candidates.push({ category: 'CARD', start: s6, end: s6 + v6.length, value: v6, checksumValid: true });
      }
    }

    // 7. Email
    var emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9-]|\.[A-Za-z0-9-])/g;
    while ((m = emailRe.exec(text)) !== null) {
      var prev7 = m.index > 0 ? text[m.index - 1] : '';
      if (/[A-Za-z0-9._%+-]/.test(prev7)) continue;
      candidates.push({ category: 'EMAIL', start: m.index, end: m.index + m[0].length, value: m[0], checksumValid: null });
    }

    // 8. Account numbers
    var accBankRe = new RegExp('(?:' + BANK_NAMES + ')\\s*(?:계좌(?:번호)?\\s*[:：]?\\s*)?([0-9][0-9-]{8,16}[0-9])(?!\\d)', 'g');
    var accLblRe = /(?:계좌(?:번호)?|입금계좌|환불계좌|지급계좌)\s*[:：]?\s*(?:[가-힣A-Za-z]{2,10}\s+)?([0-9][0-9-]{8,16}[0-9])(?!\d)/g;
    [accBankRe, accLblRe].forEach(function (rx) {
      while ((m = rx.exec(text)) !== null) {
        var accVal = m[1];
        var dcount = accVal.replace(/\D/g, '').length;
        if (dcount >= 10 && dcount <= 16) {
          var accStart = m.index + m[0].lastIndexOf(accVal);
          candidates.push({ category: 'ACCOUNT', start: accStart, end: accStart + accVal.length, value: accVal, checksumValid: null });
        }
      }
    });

    // 9. Phone numbers
    var phoneRe = /(?:^|[^\d])(01[016789]-\d{3,4}-\d{4}|01[016789]\d{7,8}|02-\d{3,4}-\d{4}|0(?:3[1-3]|4[1-4]|5[1-5]|6[1-4]|70|50\d)-\d{3,4}-\d{4}|1[568]\d{2}-\d{4})(?!\d)/g;
    while ((m = phoneRe.exec(text)) !== null) {
      var pv = m[1];
      var ps = m.index + m[0].indexOf(pv);
      candidates.push({ category: 'PHONE', start: ps, end: ps + pv.length, value: pv, checksumValid: null });
    }

    // 10. Addresses
    var addrRe = new RegExp(
      PROVINCE +
        '\\s+[가-힣0-9]{1,10}(?:시|군|구)' +
        '(?:\\s+[가-힣0-9]{1,10}(?:구|읍|면|동|가))*' +
        '\\s+[가-힣0-9]+(?:대로|로|길|동|읍|면|리|가)' +
        '(?:\\s*[0-9]+(?:길|번길|가))?' +
        '(?:\\s+(?:산\\s*)?[0-9]+(?:-[0-9]+)?(?:번지)?)?' +
        '(?:,\\s*[가-힣A-Za-z0-9\\s\\-]{1,28}(?:층|호|동|빌딩|타워|아파트|오피스텔|센터))?' +
        '(?:\\s+(?:지하\\s*)?[0-9]{1,4}(?:층|호|동)(?:\\s*[0-9]{1,5}호)?)?',
      'g'
    );
    while ((m = addrRe.exec(text)) !== null) {
      var addr = m[0].replace(/[ .,;:]+$/, '');
      if (addr.length >= 10) {
        candidates.push({ category: 'ADDRESS', start: m.index, end: m.index + addr.length, value: addr, checksumValid: null });
      }
    }

    // 11. Korean names (label + title context)
    if (detectNames) {
      var nameLblRe = new RegExp('(?:성명|이름|담당자|작성자|신청인|계약자|수신인|발신인|대표자|고객명|예금주)\\s*[:：]\\s*(' + NAME_BODY + ')(?=$|[\\s,.;:!?\\)\\]\'\"(\\n])', 'g');
      while ((m = nameLblRe.exec(text)) !== null) {
        var nm1 = m[1];
        if (isPlausibleName(nm1, true)) {
          var ns1 = m.index + m[0].lastIndexOf(nm1);
          candidates.push({ category: 'NAME', start: ns1, end: ns1 + nm1.length, value: nm1, checksumValid: null });
        }
      }
      var nameTitleRe = new RegExp('(' + NAME_BODY + ')(?=\\s*' + TITLE_SUFFIX + '(?:님)?(?:$|[\\s,.;:!?\\)\\]\'\"은는이가을를에의로과와도만부터까지께]))', 'g');
      while ((m = nameTitleRe.exec(text)) !== null) {
        if (m.index > 0 && isHangul(text[m.index - 1])) continue;
        var nm2 = m[1];
        if (isPlausibleName(nm2, false)) {
          candidates.push({ category: 'NAME', start: m.index, end: m.index + nm2.length, value: nm2, checksumValid: null });
        }
      }
    }

    var filtered = candidates.filter(function (d) {
      var t = d.value.trim();
      return !allowSet.has(t) && !allowLower.has(t.toLowerCase());
    });
    return resolveOverlaps(filtered);
  }

  function normalizeKey(category, value) {
    var s = String(value || '').trim();
    if (['RRN', 'FRN', 'CRN', 'BRN', 'CARD', 'PHONE', 'ACCOUNT'].indexOf(category) >= 0) {
      var d = s.replace(/\D+/g, '');
      if (d) return category + ':' + d;
    }
    if (category === 'EMAIL') return category + ':' + s.toLowerCase();
    return category + ':' + s.replace(/\s+/g, ' ');
  }

  function maskText(text, opts) {
    opts = opts || {};
    var tokenLang = opts.tokenLang === 'en' ? 'en' : 'ko';
    var labels = TOKEN_LABELS[tokenLang];
    var detections = detectEntities(text || '', opts);
    var mapping = {};
    var normToToken = {};
    var counters = {};
    var counts = {};

    function tokenFor(cat, val) {
      var nk = normalizeKey(cat, val);
      if (normToToken[nk]) return normToToken[nk];
      counters[cat] = (counters[cat] || 0) + 1;
      var tok = '[' + labels[cat] + '_' + counters[cat] + ']';
      normToToken[nk] = tok;
      mapping[tok] = val;
      return tok;
    }

    var pieces = [];
    var cursor = 0;
    detections.forEach(function (det) {
      pieces.push(text.slice(cursor, det.start));
      pieces.push(tokenFor(det.category, det.value));
      counts[det.category] = (counts[det.category] || 0) + 1;
      cursor = det.end;
    });
    pieces.push((text || '').slice(cursor));
    var masked = pieces.join('');

    if (opts.detectNames !== false) {
      var knownNames = [];
      Object.keys(mapping).forEach(function (tok) {
        var val = mapping[tok];
        if (tok.indexOf('[' + labels.NAME + '_') === 0 && val.length >= 3) {
          knownNames.push([val, tok]);
        }
      });
      knownNames.sort(function (a, b) { return b[0].length - a[0].length; });
      knownNames.forEach(function (pair) {
        var val = pair[0];
        var tok = pair[1];
        var rx = new RegExp(escapeRegex(val), 'g');
        var tailRe = /^(?:$|[^가-힣]|(?:께서|에게|부터|까지|이랑|은|는|이|가|을|를|의|에|로|과|와|도|만|께|랑)(?:$|[^가-힣]))/;
        masked = masked.replace(rx, function (match, offset, full) {
          var prev = offset > 0 ? full[offset - 1] : '';
          var tail = full.slice(offset + match.length);
          if (isHangul(prev) || !tailRe.test(tail)) return match;
          counts.NAME = (counts.NAME || 0) + 1;
          return tok;
        });
      });
    }

    var total = 0;
    Object.keys(counts).forEach(function (k) { total += counts[k]; });
    return {
      masked_text: masked,
      mapping: mapping,
      counts: counts,
      total_replacements: total,
      token_lang: tokenLang
    };
  }

  var ALL_LABELS_PATTERN = Object.keys(LABEL_TO_CATEGORY)
    .sort(function (a, b) { return b.length - a.length; })
    .map(escapeRegex)
    .join('|');
  var VARIANT_TOKEN_RE = new RegExp('[\\[【]\\s*(' + ALL_LABELS_PATTERN + ')[\\s_]+(\\d+)\\s*[\\]】]', 'g');
  var VARIANT_TOKEN_EXACT_RE = new RegExp('^[\\[【]\\s*(' + ALL_LABELS_PATTERN + ')[\\s_]+(\\d+)\\s*[\\]】]$');

  function restoreText(text, mapping) {
    if (!text) return { restored_text: '', restored_count: 0, unresolved_tokens: [] };
    mapping = mapping || {};
    var canonical = {};
    Object.keys(mapping).forEach(function (tok) {
      var m = String(tok).trim().match(VARIANT_TOKEN_EXACT_RE);
      if (m) {
        canonical[LABEL_TO_CATEGORY[m[1]] + ':' + parseInt(m[2], 10)] = String(mapping[tok]);
      }
    });
    var restoredCount = 0;
    var unresolved = [];
    var out = String(text).replace(VARIANT_TOKEN_RE, function (raw, lbl, idxStr) {
      if (Object.prototype.hasOwnProperty.call(mapping, raw)) {
        restoredCount += 1;
        return String(mapping[raw]);
      }
      var key = LABEL_TO_CATEGORY[lbl] + ':' + parseInt(idxStr, 10);
      if (Object.prototype.hasOwnProperty.call(canonical, key)) {
        restoredCount += 1;
        return canonical[key];
      }
      if (unresolved.indexOf(raw) < 0) unresolved.push(raw);
      return raw;
    });
    return { restored_text: out, restored_count: restoredCount, unresolved_tokens: unresolved };
  }

  var SAMPLES = {
    contract:
      '[용역 계약 검토 요청 — 가상 예시 데이터]\n' +
      '계약 당사자: (주)가상테크 (사업자등록번호: 220-81-62517)\n' +
      '담당자: 김민준 팀장님 (010-1234-5678, minjun.kim@example.com)\n' +
      '수신인: 박서연 대표 (주민번호: 900101-1234561)\n' +
      '입금계좌: 국민은행 123-456-789012\n' +
      '사업장 주소: 서울특별시 강남구 테헤란로 152, 강남파이낸스센터 12층\n' +
      '요청: 김민준과 박서연 대표가 합의한 위약금 조항의 법적 리스크를 3줄로 요약하고 정중한 수정 문안을 작성해 주세요.',
    cs:
      '[고객 상담록 요약 요청 — 가상 예시 데이터]\n' +
      '고객명: 이도윤\n' +
      '연락처: 010-9876-5432 / doyun.lee@example.co.kr\n' +
      '환불계좌: 신한은행 110-123-456789\n' +
      '상담 내용: 이도윤 고객님이 지난주 결제한 건에 대해 담당자 최지우 매니저에게 환불을 요청하셨습니다.\n' +
      '주소지: 경기도 성남시 분당구 판교역로 235, 7층 702호'
  };

  var MAX_MAPPING_JSON_BYTES = 2 * 1024 * 1024;
  var MAX_MAPPING_ENTRIES = 10000;
  var SUPPORTED_MAPPING_SCHEMA = 'promptmask-kr-map/v1';
  var FORBIDDEN_MAPPING_KEYS = ['__proto__', 'constructor', 'prototype'];

  function utf8ByteLength(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str).length;
    }
    var bytes = 0;
    for (var i = 0; i < str.length; i += 1) {
      var code = str.charCodeAt(i);
      if (code <= 0x7f) {
        bytes += 1;
      } else if (code <= 0x7ff) {
        bytes += 2;
      } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
        var next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i += 1;
        } else {
          bytes += 3;
        }
      } else {
        bytes += 3;
      }
    }
    return bytes;
  }

  function isPlainObject(val) {
    return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
  }

  function parseMappingJson(jsonText) {
    if (typeof jsonText !== 'string') {
      throw new Error('매핑 파일이 비어 있거나 2MB를 초과합니다.');
    }
    var rawBytes = utf8ByteLength(jsonText);
    var cleaned = jsonText.replace(/^\uFEFF/, '').trim();
    if (!cleaned || rawBytes > MAX_MAPPING_JSON_BYTES) {
      throw new Error('매핑 파일이 비어 있거나 2MB를 초과합니다.');
    }
    var parsed;
    try {
      parsed = JSON.parse(cleaned);
    } catch (_err) {
      throw new Error('유효한 JSON 형식이 아닙니다.');
    }
    if (!isPlainObject(parsed)) {
      throw new Error('매핑 파일은 JSON 객체여야 합니다.');
    }
    var hasSchema = Object.prototype.hasOwnProperty.call(parsed, 'schema');
    var hasMapping = Object.prototype.hasOwnProperty.call(parsed, 'mapping');
    var src;
    if (hasSchema) {
      if (parsed.schema !== SUPPORTED_MAPPING_SCHEMA) {
        throw new Error('지원하지 않는 매핑 파일 스키마입니다.');
      }
      if (!hasMapping || !isPlainObject(parsed.mapping)) {
        throw new Error('매핑 객체(mapping)를 찾을 수 없습니다.');
      }
      src = parsed.mapping;
    } else if (hasMapping) {
      if (!isPlainObject(parsed.mapping)) {
        throw new Error('매핑 객체(mapping) 형식이 올바르지 않습니다.');
      }
      src = parsed.mapping;
    } else {
      src = parsed;
    }

    var clean = Object.create(null);
    var counts = {};
    var keys = Object.keys(src);
    if (keys.length === 0) {
      throw new Error('불러올 치환 항목이 없습니다.');
    }
    if (keys.length > MAX_MAPPING_ENTRIES) {
      throw new Error('매핑 항목이 너무 많습니다 (최대 ' + MAX_MAPPING_ENTRIES + '건).');
    }
    for (var i = 0; i < keys.length; i += 1) {
      var rawKey = keys[i];
      var trimmedKey = String(rawKey).trim();
      if (
        FORBIDDEN_MAPPING_KEYS.indexOf(rawKey) >= 0 ||
        FORBIDDEN_MAPPING_KEYS.indexOf(trimmedKey) >= 0
      ) {
        throw new Error('허용되지 않는 키가 포함되어 있습니다.');
      }
      if (!trimmedKey) {
        throw new Error('유효하지 않은 토큰 키가 포함되어 있습니다.');
      }
      if (Object.prototype.hasOwnProperty.call(clean, trimmedKey)) {
        throw new Error('중복된 토큰 키가 포함되어 있습니다.');
      }
      var val = src[rawKey];
      if (typeof val !== 'string') {
        throw new Error('매핑 값은 모두 문자열이어야 합니다.');
      }
      clean[trimmedKey] = val;
      var m = trimmedKey.match(VARIANT_TOKEN_EXACT_RE);
      var cat = m && Object.prototype.hasOwnProperty.call(LABEL_TO_CATEGORY, m[1])
        ? LABEL_TO_CATEGORY[m[1]]
        : 'CUSTOM';
      counts[cat] = (counts[cat] || 0) + 1;
    }

    return {
      mapping: clean,
      counts: counts,
      total_entries: keys.length
    };
  }

  var api = {
    detectEntities: detectEntities,
    maskText: maskText,
    restoreText: restoreText,
    parseMappingJson: parseMappingJson,
    SAMPLES: SAMPLES
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (global) {
    global.PromptMaskKR = api;
  }

  // Browser UI wiring (runs only when the interactive DOM exists; zero inline scripts or innerHTML).
  function bindBrowserUI() {
    var inputEl = document.getElementById('pmkr-input');
    var maskedEl = document.getElementById('pmkr-masked');
    var aiEl = document.getElementById('pmkr-ai-output');
    var restoredEl = document.getElementById('pmkr-restored');
    var glossaryEl = document.getElementById('pmkr-glossary');
    var langEl = document.getElementById('pmkr-token-lang');
    var namesEl = document.getElementById('pmkr-detect-names');
    var statsEl = document.getElementById('pmkr-stats');
    var mapBodyEl = document.getElementById('pmkr-map-body');
    var restoreStatusEl = document.getElementById('pmkr-restore-status');
    var maskBtn = document.getElementById('pmkr-btn-mask');
    var copyBtn = document.getElementById('pmkr-btn-copy');
    var restoreBtn = document.getElementById('pmkr-btn-restore');
    var copyRestoredBtn = document.getElementById('pmkr-btn-copy-restored');
    var clearBtn = document.getElementById('pmkr-btn-clear');
    var dlMapBtn = document.getElementById('pmkr-btn-dl-map');
    var loadMapBtn = document.getElementById('pmkr-btn-load-map');
    var loadMapInput = document.getElementById('pmkr-input-map');
    var sampleBtns = document.querySelectorAll('[data-pmkr-sample]');

    if (!inputEl || !maskedEl || !maskBtn) return;

    var currentMapping = Object.create(null);
    var mapLoadSeq = 0;
    var activeMapReader = null;

    function cancelPendingMapLoad() {
      mapLoadSeq += 1;
      if (activeMapReader) {
        try {
          activeMapReader.abort();
        } catch (_err) {
          // Ignore abort errors on completed readers.
        }
        activeMapReader = null;
      }
    }

    function renderMapping(mapping, counts, total) {
      if (statsEl) {
        var parts = Object.keys(counts).map(function (k) { return k + ' ' + counts[k] + '건'; });
        statsEl.textContent = total > 0
          ? '총 ' + total + '건 가명처리됨 (네트워크 전송 0바이트) · ' + parts.join(', ')
          : '감지된 민감정보가 없습니다 (네트워크 전송 0바이트).';
      }
      if (!mapBodyEl) return;
      while (mapBodyEl.firstChild) mapBodyEl.removeChild(mapBodyEl.firstChild);
      var keys = Object.keys(mapping);
      if (keys.length === 0) {
        var emptyTr = document.createElement('tr');
        var emptyTd = document.createElement('td');
        emptyTd.colSpan = 2;
        emptyTd.textContent = '치환된 항목이 없습니다.';
        emptyTr.appendChild(emptyTd);
        mapBodyEl.appendChild(emptyTr);
        return;
      }
      keys.forEach(function (tok) {
        var tr = document.createElement('tr');
        var tdTok = document.createElement('td');
        var code = document.createElement('code');
        code.textContent = tok;
        tdTok.appendChild(code);
        var tdVal = document.createElement('td');
        tdVal.textContent = mapping[tok];
        tr.appendChild(tdTok);
        tr.appendChild(tdVal);
        mapBodyEl.appendChild(tr);
      });
    }

    function runMask() {
      cancelPendingMapLoad();
      var glossary = glossaryEl && glossaryEl.value
        ? glossaryEl.value.split(/[,\n]+/).map(function (s) { return s.trim(); }).filter(Boolean)
        : [];
      var res = maskText(inputEl.value, {
        tokenLang: langEl ? langEl.value : 'ko',
        glossary: glossary,
        detectNames: namesEl ? namesEl.checked : true
      });
      currentMapping = res.mapping;
      maskedEl.value = res.masked_text;
      renderMapping(res.mapping, res.counts, res.total_replacements);
      if (aiEl && !aiEl.value.trim()) {
        aiEl.value = res.masked_text;
      }
    }

    function runRestore() {
      if (!aiEl || !restoredEl) return;
      var res = restoreText(aiEl.value, currentMapping);
      restoredEl.value = res.restored_text;
      if (restoreStatusEl) {
        var msg = '복원 완료: ' + res.restored_count + '건 치환됨 (브라우저 로컬 처리)';
        if (res.unresolved_tokens.length > 0) {
          msg += ' · 미매핑 토큰: ' + res.unresolved_tokens.join(', ');
        }
        restoreStatusEl.textContent = msg;
      }
    }

    maskBtn.addEventListener('click', runMask);
    if (restoreBtn) restoreBtn.addEventListener('click', runRestore);

    if (copyBtn) {
      copyBtn.addEventListener('click', function () {
        if (!maskedEl.value) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(maskedEl.value).then(function () {
            copyBtn.textContent = '복사됨 ✓';
            setTimeout(function () { copyBtn.textContent = '가명화 프롬프트 복사'; }, 1500);
          }).catch(function () { maskedEl.select(); });
        } else {
          maskedEl.select();
        }
      });
    }

    if (copyRestoredBtn && restoredEl) {
      copyRestoredBtn.addEventListener('click', function () {
        if (!restoredEl.value) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(restoredEl.value).then(function () {
            copyRestoredBtn.textContent = '복사됨 ✓';
            setTimeout(function () { copyRestoredBtn.textContent = '복원 결과 복사'; }, 1500);
          }).catch(function () { restoredEl.select(); });
        } else {
          restoredEl.select();
        }
      });
    }

    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        cancelPendingMapLoad();
        inputEl.value = '';
        maskedEl.value = '';
        if (aiEl) aiEl.value = '';
        if (restoredEl) restoredEl.value = '';
        if (glossaryEl) glossaryEl.value = '';
        currentMapping = Object.create(null);
        renderMapping(currentMapping, {}, 0);
        if (restoreStatusEl) restoreStatusEl.textContent = '';
      });
    }

    if (dlMapBtn) {
      dlMapBtn.addEventListener('click', function () {
        var payload = JSON.stringify({ schema: 'promptmask-kr-map/v1', mapping: currentMapping }, null, 2);
        var blob = new Blob([payload], { type: 'application/json' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'promptmask-kr-map.json';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      });
    }

    if (loadMapBtn && loadMapInput) {
      loadMapBtn.addEventListener('click', function () {
        loadMapInput.value = '';
        loadMapInput.click();
      });
      loadMapInput.addEventListener('change', function () {
        cancelPendingMapLoad();
        var file = loadMapInput.files && loadMapInput.files[0];
        if (!file) return;
        if (file.name && !/\.json$/i.test(file.name) && file.type && file.type !== 'application/json') {
          if (restoreStatusEl) {
            restoreStatusEl.textContent = '매핑 불러오기 실패: JSON(.json) 파일을 선택해 주세요.';
          }
          return;
        }
        if (file.size === 0 || file.size > MAX_MAPPING_JSON_BYTES) {
          if (restoreStatusEl) {
            restoreStatusEl.textContent = '매핑 불러오기 실패: 파일이 비어 있거나 2MB를 초과합니다.';
          }
          return;
        }
        if (typeof FileReader === 'undefined') {
          if (restoreStatusEl) {
            restoreStatusEl.textContent = '매핑 불러오기 실패: 이 브라우저는 로컬 파일 읽기를 지원하지 않습니다.';
          }
          return;
        }
        var seq = mapLoadSeq;
        var reader = new FileReader();
        activeMapReader = reader;
        reader.onload = function () {
          if (seq !== mapLoadSeq) return;
          activeMapReader = null;
          try {
            var parsed = parseMappingJson(String(reader.result || ''));
            currentMapping = parsed.mapping;
            renderMapping(parsed.mapping, parsed.counts, parsed.total_entries);
            if (aiEl && aiEl.value.trim()) {
              runRestore();
              if (restoreStatusEl) {
                restoreStatusEl.textContent += ' · 매핑 JSON ' + parsed.total_entries + '건 불러옴';
              }
            } else if (restoreStatusEl) {
              restoreStatusEl.textContent = '매핑 JSON 불러오기 완료: ' + parsed.total_entries + '개 토큰 준비됨 (AI 응답을 붙여넣고 원본으로 복원을 누르세요)';
            }
          } catch (err) {
            if (restoreStatusEl) {
              restoreStatusEl.textContent = '매핑 불러오기 실패: ' + (err && err.message ? err.message : '파일 형식 오류');
            }
          }
        };
        reader.onerror = function () {
          if (seq !== mapLoadSeq) return;
          activeMapReader = null;
          if (restoreStatusEl) {
            restoreStatusEl.textContent = '매핑 불러오기 실패: 로컬 파일을 읽을 수 없습니다.';
          }
        };
        reader.onabort = function () {
          if (activeMapReader === reader) activeMapReader = null;
        };
        reader.readAsText(file, 'utf-8');
      });
    }

    sampleBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var key = btn.getAttribute('data-pmkr-sample');
        if (SAMPLES[key]) {
          inputEl.value = SAMPLES[key];
          if (aiEl) aiEl.value = '';
          if (restoredEl) restoredEl.value = '';
          runMask();
        }
      });
    });

    // Run once on load with initial sample text if pre-populated.
    if (inputEl.value.trim()) {
      runMask();
    }
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', bindBrowserUI);
    } else {
      bindBrowserUI();
    }
  }
})(typeof window !== 'undefined' ? window : globalThis);
