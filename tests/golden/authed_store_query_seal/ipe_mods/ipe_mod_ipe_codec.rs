use crate::*;

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum IpeCodecColType {
    CText,
    CInt,
    CReal,
    CBool,
    CBlob,
    CTime,
    CDecimal,
    CMoney,
    CNull(Box<IpeCodecColType>),
}

impl IpeStringify for IpeCodecColType {
    fn ipe_show(&self) -> String {
        match self {
            IpeCodecColType::CText => "CText".to_string(),
            IpeCodecColType::CInt => "CInt".to_string(),
            IpeCodecColType::CReal => "CReal".to_string(),
            IpeCodecColType::CBool => "CBool".to_string(),
            IpeCodecColType::CBlob => "CBlob".to_string(),
            IpeCodecColType::CTime => "CTime".to_string(),
            IpeCodecColType::CDecimal => "CDecimal".to_string(),
            IpeCodecColType::CMoney => "CMoney".to_string(),
            IpeCodecColType::CNull(p0) => format!("CNull {}", IpeStringify::ipe_argument(p0)),
        }
    }
}

impl RetainedBytes for IpeCodecColType {
    fn retained_bytes(&self) -> Option<Bytes> {
        match self {
            IpeCodecColType::CText => Bytes::inline::<Self>(),
            IpeCodecColType::CInt => Bytes::inline::<Self>(),
            IpeCodecColType::CReal => Bytes::inline::<Self>(),
            IpeCodecColType::CBool => Bytes::inline::<Self>(),
            IpeCodecColType::CBlob => Bytes::inline::<Self>(),
            IpeCodecColType::CTime => Bytes::inline::<Self>(),
            IpeCodecColType::CDecimal => Bytes::inline::<Self>(),
            IpeCodecColType::CMoney => Bytes::inline::<Self>(),
            IpeCodecColType::CNull(p0) => Bytes::inline::<Self>()?.plus(p0),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum IpeCodecShape {
    SRecord(Vec<(String, IpeCodecColType)>),
    SScalar(IpeCodecColType),
    SBlob,
}

impl IpeStringify for IpeCodecShape {
    fn ipe_show(&self) -> String {
        match self {
            IpeCodecShape::SRecord(p0) => format!("SRecord {}", IpeStringify::ipe_argument(p0)),
            IpeCodecShape::SScalar(p0) => format!("SScalar {}", IpeStringify::ipe_argument(p0)),
            IpeCodecShape::SBlob => "SBlob".to_string(),
        }
    }
}

impl RetainedBytes for IpeCodecShape {
    fn retained_bytes(&self) -> Option<Bytes> {
        match self {
            IpeCodecShape::SRecord(p0) => Bytes::inline::<Self>()?.plus(p0),
            IpeCodecShape::SScalar(p0) => Bytes::inline::<Self>()?.plus(p0),
            IpeCodecShape::SBlob => Bytes::inline::<Self>(),
        }
    }
}

pub(crate) enum IpeCodecCodec<T1: 'static> {
    Codec(RecEncMkDecShp<T1>),
}

impl<T1: Clone + 'static> Clone for IpeCodecCodec<T1> {
    fn clone(&self) -> Self {
        match self {
            IpeCodecCodec::Codec(p0) => IpeCodecCodec::Codec(p0.clone()),
        }
    }
}

impl<T1: IpeStringify + 'static> IpeStringify for IpeCodecCodec<T1> {
    fn ipe_show(&self) -> String {
        match self {
            IpeCodecCodec::Codec(_) => format!("Codec {}", "<function>"),
        }
    }
}

impl<T1: RetainedBytes + 'static> RetainedBytes for IpeCodecCodec<T1> {
    fn retained_bytes(&self) -> Option<Bytes> {
        match self {
            IpeCodecCodec::Codec(..) => None,
        }
    }
}

pub(crate) fn user_ipe_codec_shape<T1: Clone>(codec: IpeCodecCodec<T1>) -> IpeCodecShape {
    let _ipe_recursion_guard = crate::recursion_guard();
    match codec {
        IpeCodecCodec::Codec(r) => (r).shp.clone(),
    }
}
