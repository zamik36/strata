use hyper::http::{Extensions, HeaderMap, Method, Uri};
use quick_xml::{
    Reader,
    escape::unescape,
    events::{BytesStart, Event},
    name::QName,
};
use s3s::dto::CompleteMultipartUploadOutput;
use s3s::path::parse_path_style;
use s3s::route::S3Route;
use s3s::xml::{Serialize as _, Serializer};
use strata_store::{CompletedPart, ObjectChecksum};

use super::{
    Body, CONTENT_LENGTH, CONTENT_TYPE, ETag, EscapeXmlCarriageReturns, Gateway, HeaderValue,
    MAX_PARTS, S3Error, S3ErrorCode, S3Request, S3Response, S3Result, X_AMZ_CONTENT_SHA256,
    blocking, check_headers, check_multipart_query, decode_crc, is_payload_sha256, is_xml_text,
    operation_slot, percent_decode_str, s3_error, store_error, upload_error,
};

pub(crate) const MAX_COMPLETE_BYTES: usize = 64 * 1024;
pub(crate) const COMPLETE_MULTIPART_UPLOAD: &str = "CompleteMultipartUpload";
const XML_NAMESPACE: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
const ROOT: &str = COMPLETE_MULTIPART_UPLOAD;

pub(super) struct CompleteRoute(pub(super) Gateway);

// The modeled s3s handler accepts unquoted ETags and discards unknown XML
// fields. This route uses the same SigV4 verifier and consumes its verified
// body only after applying the local profile and acquiring both permits.
#[async_trait::async_trait]
impl S3Route for CompleteRoute {
    fn is_match(
        &self,
        method: &Method,
        uri: &Uri,
        _headers: &HeaderMap,
        _extensions: &mut Extensions,
    ) -> bool {
        method == Method::POST
            && uri.query().is_some_and(|query| {
                check_multipart_query(query, COMPLETE_MULTIPART_UPLOAD).is_ok()
            })
    }

    async fn call(&self, mut request: S3Request<Body>) -> S3Result<S3Response<Body>> {
        let credentials = request.credentials.ok_or(S3ErrorCode::AccessDenied)?;
        let grant = self.0.keys.grant(&credentials.access_key)?;
        let path = percent_decode_str(request.uri.path())
            .decode_utf8()
            .map_err(|_| S3ErrorCode::InvalidURI)?;
        let path = parse_path_style(&path).map_err(|_| S3ErrorCode::InvalidURI)?;
        let (bucket, key) = path.as_object().ok_or(S3ErrorCode::InvalidURI)?;
        if grant.is_some_and(|grant| !grant.permits(COMPLETE_MULTIPART_UPLOAD, &path)) {
            return Err(S3ErrorCode::AccessDenied.into());
        }
        check_headers(&request.headers, &["content-type"], false)?;
        let size = completion_body_length(&request.headers)?;
        if !request
            .headers
            .get(&X_AMZ_CONTENT_SHA256)
            .is_some_and(|digest| is_payload_sha256(digest.as_bytes()))
        {
            return Err(s3_error!(
                InvalidRequest,
                "A signed SHA-256 payload digest is required"
            ));
        }
        if !is_xml_text(key) {
            return Err(s3_error!(
                InvalidArgument,
                "The key cannot be represented in XML"
            ));
        }
        let upload_id = request
            .uri
            .query()
            .and_then(|query| {
                query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("uploadId="))
            })
            .ok_or(S3ErrorCode::InvalidArgument)?;
        let upload_id = percent_decode_str(upload_id)
            .decode_utf8()
            .map_err(|_| S3ErrorCode::NoSuchUpload)?
            .into_owned();
        let scoped = grant.is_some();
        let slot = operation_slot(&request.extensions, grant)?;

        let xml = request
            .input
            .store_all_limited(size)
            .await
            .map_err(upload_error)?;
        if xml.len() != size {
            return Err(S3ErrorCode::IncompleteBody.into());
        }
        let (parts, checksums) = parse_completion(&xml)?;
        let bucket = bucket.to_owned();
        let key = key.to_owned();
        let store = self.0.store.clone();
        blocking(slot, move || {
            // Complete the commit before serializing the final HTTP response.
            let (meta, checksum) = store
                .complete_multipart_upload_with_checksums(
                    &bucket,
                    &key,
                    &upload_id,
                    scoped.then_some(credentials.access_key.as_str()),
                    &parts,
                    &checksums,
                )
                .map_err(store_error)?;
            let escape_cr = key.contains('\r');
            let crc = super::encode_object_checksum(checksum, &meta.etag);
            let output = CompleteMultipartUploadOutput {
                bucket: Some(bucket),
                key: Some(key),
                e_tag: Some(ETag::Strong(meta.etag)),
                checksum_crc32: crc.checksum_crc32,
                checksum_crc64nvme: crc.checksum_crc64nvme,
                checksum_type: crc.checksum_type,
                ..Default::default()
            };
            let mut xml = Vec::new();
            let mut serializer = Serializer::new(&mut xml);
            serializer
                .decl()
                .and_then(|()| output.serialize(&mut serializer))
                .map_err(|error| {
                    S3Error::with_source(S3ErrorCode::InternalError, Box::new(error))
                })?;
            let mut response = S3Response::new(Body::from(xml));
            response
                .headers
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
            if escape_cr {
                response.extensions.insert(EscapeXmlCarriageReturns);
            }
            Ok(response)
        })
        .await
    }
}

pub(crate) fn completion_body_length(headers: &HeaderMap) -> S3Result<usize> {
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    let length = lengths.next().ok_or(S3ErrorCode::MissingContentLength)?;
    if lengths.next().is_some()
        || length.as_bytes().is_empty()
        || !length.as_bytes().iter().all(u8::is_ascii_digit)
    {
        return Err(S3ErrorCode::InvalidRequest.into());
    }
    let length = length
        .to_str()
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|&value| value <= MAX_COMPLETE_BYTES)
        .ok_or(S3ErrorCode::EntityTooLarge)?;
    Ok(length)
}

fn parse_completion(xml: &[u8]) -> S3Result<(Vec<CompletedPart>, Vec<ObjectChecksum>)> {
    let mut reader = Reader::from_reader(xml);
    let mut event = reader.read_event().map_err(|_| malformed_xml())?;
    if let Event::Decl(decl) = event {
        // The individual version/encoding accessors ignore later duplicates.
        let declaration = BytesStart::from_content(decl.as_ref(), "xml".len());
        let mut attributes = declaration.attributes();
        let Some(Ok(version)) = attributes.next() else {
            return Err(malformed_xml());
        };
        if version.key != QName("version") || version.value.as_ref() != "1.0" {
            return Err(malformed_xml());
        }
        let mut standalone = false;
        for attribute in attributes {
            let attribute = attribute.map_err(|_| malformed_xml())?;
            match attribute.key.as_ref() {
                "encoding" if !standalone && attribute.value.eq_ignore_ascii_case("UTF-8") => {}
                "standalone" if matches!(attribute.value.as_ref(), "yes" | "no") => {
                    standalone = true
                }
                _ => return Err(malformed_xml()),
            }
        }
        event = reader.read_event().map_err(|_| malformed_xml())?;
    }
    let Event::Start(root) = skip_whitespace(&mut reader, event)? else {
        return Err(malformed_xml());
    };
    if root.name() != QName(ROOT) {
        return Err(malformed_xml());
    }
    let mut attrs = root.attributes();
    if let Some(attr) = attrs.next() {
        let attr = attr.map_err(|_| malformed_xml())?;
        if attr.key != QName("xmlns")
            || attr.value.as_ref() != XML_NAMESPACE
            || attrs.next().is_some()
        {
            return Err(malformed_xml());
        }
    }

    let mut parts = Vec::new();
    let mut checksums = Vec::new();
    loop {
        match next_element(&mut reader)? {
            Event::Start(part)
                if part.name() == QName("Part") && part.attributes().next().is_none() =>
            {
                if parts.len() == usize::from(MAX_PARTS) {
                    return Err(malformed_xml());
                }
                let (part, checksum) = parse_part(&mut reader)?;
                parts.push(part);
                if let Some(checksum) = checksum {
                    checksums.push(checksum);
                }
            }
            Event::End(end) if end.name() == QName(ROOT) && !parts.is_empty() => break,
            _ => return Err(malformed_xml()),
        }
    }
    if !matches!(next_element(&mut reader)?, Event::Eof) {
        return Err(malformed_xml());
    }
    if !checksums.is_empty() && checksums.len() != parts.len() {
        return Err(S3ErrorCode::InvalidPart.into());
    }
    Ok((parts, checksums))
}

fn parse_part(reader: &mut Reader<&[u8]>) -> S3Result<(CompletedPart, Option<ObjectChecksum>)> {
    let mut number = None;
    let mut etag = None;
    let mut checksum = None;
    loop {
        match next_element(reader)? {
            Event::Start(field) if field.attributes().next().is_none() => {
                let name = field.name();
                match name.as_ref() {
                    "ChecksumCRC32" | "ChecksumCRC64NVME" if checksum.is_none() => {
                        let value = reader.read_text(name).map_err(|_| malformed_xml())?;
                        checksum = Some(if name == QName("ChecksumCRC32") {
                            ObjectChecksum::Crc32(decode_crc(value.as_bytes())?)
                        } else {
                            ObjectChecksum::Crc64Nvme(decode_crc(value.as_bytes())?)
                        });
                    }
                    "PartNumber" if number.is_none() => {
                        let value = reader.read_text(name).map_err(|_| malformed_xml())?;
                        number = Some(
                            value
                                .parse::<u16>()
                                .ok()
                                .filter(|number| {
                                    value.bytes().all(|byte| byte.is_ascii_digit())
                                        && (1..=MAX_PARTS).contains(number)
                                })
                                .ok_or(S3ErrorCode::InvalidArgument)?,
                        );
                    }
                    "ETag" if etag.is_none() => {
                        let value = reader.read_text(name).map_err(|_| malformed_xml())?;
                        let value = unescape(&value).map_err(|_| malformed_xml())?;
                        let [b'"', digest @ .., b'"'] = value.as_bytes() else {
                            return Err(S3ErrorCode::InvalidPart.into());
                        };
                        if digest.len() != 32 || !digest.iter().all(u8::is_ascii_hexdigit) {
                            return Err(S3ErrorCode::InvalidPart.into());
                        }
                        let mut bytes = [0; 16];
                        for (byte, pair) in bytes.iter_mut().zip(digest.as_chunks::<2>().0) {
                            let pair =
                                std::str::from_utf8(pair).map_err(|_| S3ErrorCode::InvalidPart)?;
                            *byte = u8::from_str_radix(pair, 16)
                                .map_err(|_| S3ErrorCode::InvalidPart)?;
                        }
                        etag = Some(bytes);
                    }
                    _ => return Err(malformed_xml()),
                }
            }
            Event::End(end) if end.name() == QName("Part") => {
                return Ok((
                    CompletedPart {
                        number: number.ok_or_else(malformed_xml)?,
                        etag: etag.ok_or_else(malformed_xml)?,
                    },
                    checksum,
                ));
            }
            _ => return Err(malformed_xml()),
        }
    }
}

fn next_element<'a>(reader: &mut Reader<&'a [u8]>) -> S3Result<Event<'a>> {
    let event = reader.read_event().map_err(|_| malformed_xml())?;
    skip_whitespace(reader, event)
}

fn skip_whitespace<'a>(reader: &mut Reader<&'a [u8]>, mut event: Event<'a>) -> S3Result<Event<'a>> {
    while matches!(&event, Event::Text(text)
        if text.bytes().all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n')))
    {
        event = reader.read_event().map_err(|_| malformed_xml())?;
    }
    Ok(event)
}

fn malformed_xml() -> S3Error {
    S3ErrorCode::MalformedXML.into()
}
